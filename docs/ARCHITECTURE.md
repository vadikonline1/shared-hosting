# hpanel: arhitectură

Panel de hosting propriu (în stilul cPanel / CyberPanel / FastPanel), construit în jurul a trei reguli:

1. **Root doar la instalare.** `install/install.sh` rulează o singură dată ca root. După aceea, panelul și tot ce administrează rulează sub utilizatori fără privilegii.
2. **OpenLiteSpeed pe 443** pentru site-uri și pentru panel (`panel.<domeniu>` și `admin.<domeniu>`).
3. **PHP-ul serverului e implicit.** Instalatorul pune ultima versiune `lsphp` din repo-ul LiteSpeed, iar ea devine versiunea implicită a fiecărui site nou.

## Stack

| Componentă | Alegere | De ce |
|---|---|---|
| Panel | Go, un singur binar static (`/opt/hpanel/bin/hpanel`) | Fără runtime de instalat, fără PHP-FPM separat pentru panel, ușor de izolat cu systemd |
| Stare panel | SQLite în `/var/lib/hpanel/panel.db` (0700) | Fără încă un serviciu; site-urile nu o pot citi |
| Web server | OpenLiteSpeed | Cerut; LSAPI rapid pentru PHP, `.htaccess` compatibil. Comparat cu NGINX + PHP-FPM: vezi „OpenLiteSpeed sau NGINX” |
| PHP | `lsphpXX` cel mai nou din repo-ul LiteSpeed | Detectat automat la instalare, nu e scris în cod |
| Baze de date | MariaDB | Standard în hosting |
| SSL | acme.sh + Let's Encrypt, cu ZeroSSL de rezervă (HTTP-01; DNS-01 prin Cloudflare) | Rulează ca utilizatorul panelului, inclusiv reînnoirea din crontab-ul lui |
| E-mail | Exim local (`127.0.0.1:25`) | Notificări panel și `mail()` din PHP; căsuțe poștale în etapa 4 |
| Aplicații Node.js / Docker | Docker **rootless**, daemon al utilizatorului `hpapps` | Un container compromis ajunge cel mult `hpapps`, nu root |
| DNS | Cloudflare API (token cu `Zone:Read` + `DNS:Edit`) | Înregistrări create automat; SSL prin DNS-01 |
| Firewall | nftables (tabel propriu `inet hpanel`) sau firewalld dacă rulează | Același comportament pe Ubuntu/Debian și Rocky/Alma |
| UI | HTML randat pe server (`html/template`), JS doar pentru afișarea câmpurilor | Suprafață de atac mică, CSP strict (`default-src 'self'`) |

## Distribuții suportate

Ubuntu 22.04/24.04, Debian 12/13, Rocky Linux / AlmaLinux / RHEL 9 și 10. Diferențele sunt toate în `install/install.sh`:

| | Ubuntu / Debian | Rocky / Alma / RHEL |
|---|---|---|
| Pachete | apt | dnf + EPEL (pentru Exim) + CRB |
| PHP | `lsphpXX` din repo LiteSpeed, cel mai nou | la fel |
| Exim | `exim4-daemon-light`, `update-exim4.conf` | `exim` din EPEL, `exim.conf` editat; Postfix oprit |
| Firewall | nftables, tabel `inet hpanel` | firewalld dacă e activ (implicit pe Rocky), altfel nftables |
| SELinux | — | `httpd_can_network_connect`, `restorecon` pe directoarele panelului |
| Docker | repo `download.docker.com/linux/{ubuntu,debian}` | repo `download.docker.com/linux/rhel` |

## Utilizatori și permisiuni

| Utilizator | Ce rulează | Poate | Nu poate |
|---|---|---|---|
| `root` | `install.sh` (o dată); masterul OLS (ca să deschidă portul 443); unitățile fixe `hpanel-ols-reload.service`, `hpanel-firewall(-apply).service`, `hpanel-shield.service`, `hpanel-os-update.service`, `hpanel-cert-scan.service` și `hpanel-update.service` | tot | — |
| `hpanel` | procesul panelului, acme.sh, cron-ul de reînnoire SSL | să scrie în `/var/lib/hpanel` (inclusiv config OLS și certificate), `/home/hpsites`, `/srv/hpanel`; să creeze baze MariaDB; să comande daemonul Docker rootless | sudo, setuid, capabilități (`NoNewPrivileges`, `CapabilityBoundingSet=` gol), să scrie în restul sistemului (`ProtectSystem=strict`) |
| `hpsites` | procesele PHP ale site-urilor (și workerii OLS pe versiunile vechi) | să citească/scrie fișierele site-urilor | să citească datele panelului (`/var/lib/hpanel` e 0700, `/etc/hpanel` e root:hpanel 0640) |
| `lswrkr` | workerii OLS pe versiunile noi (`workerUser`) | să citească fișierele site-urilor (membru `hpsites`) | — |
| `hpapps` | daemonul Docker rootless și containerele aplicațiilor | să scrie în `app/` și `data/` ale site-urilor de tip aplicație (ACL-uri puse de panel) | root: containerele rulează într-un user namespace al lui `hpapps` |
| `hppython` | doar la instalare: descarcă uv și versiunile Python în `/opt/hpanel/python` | să scrie acolo cât rulează instalatorul; apoi totul trece la root | login, orice serviciu |
| `hprust` | doar la instalare: descarcă rustup și compilatorul Rust în `/opt/hpanel/rust` | să scrie într-un director temporar de acolo; apoi totul trece la root | login, orice serviciu |

`hpanel` e membru al grupului `hpsites`, invers nu. Directoarele site-urilor sunt `hpanel:hpsites` cu bitul setgid, deci tot ce creează panelul sau PHP rămâne în grupul `hpsites` și poate fi gestionat de ambele părți.

### Singurul punct unde e nevoie de root după instalare: reload OLS

OLS trebuie repornit grațios după fiecare schimbare de configurație, iar `lswsctrl restart` cere root. Varianta aleasă **nu folosește sudo**:

- panelul scrie un timestamp în `/var/lib/hpanel/run/ols-reload` (fișier al lui);
- `hpanel-ols-reload.path` (unitate systemd instalată de root) observă modificarea;
- systemd pornește `hpanel-ols-reload.service`, care rulează **exact** `lswsctrl restart`.

Panelul nu poate trimite argumente, comenzi sau căi. Poate doar cere „reîncarcă”. Limită: maxim 20 de reload-uri pe minut.

**Alternative respinse:** o regulă sudoers (`hpanel ALL=(root) NOPASSWD: lswsctrl restart`) ar funcționa, dar ar lăsa `sudo` disponibil pentru utilizatorul panelului și ar intra în conflict cu `NoNewPrivileges`. Rularea OLS complet ca `hpanel` (cu `CAP_NET_BIND_SERVICE`) ar elimina și unitatea de reload, dar atunci PHP-ul site-urilor ar rula ca `hpanel` și ar putea citi baza panelului.

Unitățile `.path` au pe serviciul pornit `StartLimitIntervalSec=0` sau o limită mare: cu limita implicită (5 porniri în 10 secunde) unitatea `.path` rămânea oprită după câteva cereri la rând și panelul nu mai putea crea site-uri. Monitorizarea urmărește și aceste unități.

La o instalare nouă pe Rocky, MariaDB ascultă doar pe 127.0.0.1 (`/etc/my.cnf.d/hpanel.cnf`); o instalare existentă nu e schimbată, dar portul e închis în firewall.

### Ce controlează `hpanel` în configurația OLS

`httpd_config.conf` rămâne al lui root. La instalare, `hpanel ols-prepare` (singura subcomandă care acceptă root, o transformare de text) scoate listener-ele care ocupă deja 80/443, setează `user`/`group` la `hpsites` și adaugă o linie `include /var/lib/hpanel/ols/main.conf`. Panelul generează doar acel fișier și `vhosts/*.conf`, din șabloane fixe (`internal/ols`).

Configurația și certificatele panelului stau în `/var/lib/hpanel`, **nu** în `/usr/local/lsws/conf`: la fiecare pornire OLS schimbă proprietarul întregului `conf/` în `lsadm:<grupul serverului>`, ceea ce ar fi făcut cheile private citibile de PHP (găsit la testul cu OLS real). Toate valorile din șabloane (domenii, căi, slug-uri) trec prin validare strictă (`internal/validate`), deci nu pot injecta directive.

**Risc rămas, de știut:** cine compromite utilizatorul `hpanel` poate scrie configurație OLS arbitrară în fișierul inclus. Masterul OLS citește acel fișier ca root. Workerii și PHP rulează însă ca `hpsites`, nu ca root, deci nu e echivalent cu root direct, dar e cea mai sensibilă suprafață și trebuie tratată ca atare (vezi etapa 5: validarea config-ului de un helper root înainte de reload).

## Izolarea între site-uri: compromisul ales pentru etapa 1

Izolarea completă, cu câte un utilizator Linux per site (ca în cPanel), cere `useradd`, adică root, la fiecare site nou. Asta contrazice regula 1.

**Etapa 1** rulează toate site-urile ca `hpsites` și le separă prin `open_basedir`, `upload_tmp_dir`, `session.save_path` și `sys_temp_dir` per site (forțate cu `php_admin_value`, deci nu pot fi schimbate din `.htaccess` sau `ini_set`) și prin `restrained 1` în OLS. E suficient pentru site-urile tale. **Nu e suficient pentru clienți care nu au încredere unul în altul**: un proces PHP poate citi fișierele altui site prin `exec()`/`proc_open()` dacă nu sunt dezactivate.

**Implicit acum: un utilizator Linux per site** (`--shared-sites-user` păstrează varianta comună de mai sus). Fiecare site are utilizatorul `hp_<slug>` și directorul `/home/<domeniu>` (0750, al utilizatorului site-ului, fără acces pentru „others”):

- Root intervine doar prin `hpanel-siteusers.path` → `hpanel siteusers-apply`: panelul lasă o cerere JSON („create” sau „delete” pentru un domeniu și un slug); root o validează din nou și poate doar să creeze sau să șteargă utilizatorul `hp_<slug>` cu home-ul exact `/home/<domeniu>`. Un utilizator existent cu alt home e refuzat, deci o cerere nu poate atinge alte conturi sau căi.
- Accesul se dă prin ACL-uri POSIX (și implicite, moștenite): utilizatorul site-ului și grupul lui `rwX`, panelul (`hpanel`) `rwX`, workerii OLS (`lswrkr`/`hpsites`) doar `rX`, `hpapps` doar traversare până la `app/` și `data/`.
- PHP: fiecare vhost are `extUser`/`extGroup` = `hp_<slug>`, deci lsphp rulează ca utilizatorul site-ului. Validatorul OLS acceptă `extUser` în vhost-uri doar cu nume `hp_…`.
- Cron: `hpanel-cron` rulează ca root (doar `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`, `CAP_DAC_READ_SEARCH`) și pornește fiecare job prin `hpanel cron-exec` cu identitatea utilizatorului site-ului, verificată (nume `hp_…`, home egal cu directorul jobului, sub `/home`). Comanda, fișierele și logul `logs/cron.log` sunt deschise doar de acel utilizator; `cron-exec` refuză să ruleze ca root.
- Migrare: la pornire, panelul cere utilizatorul pentru fiecare site care nu îl are; root mută `/home/hpsites/<domeniu>` în `/home/<domeniu>`, trece fișierele create de `hpsites` la utilizatorul site-ului (fără a urma symlink-uri) și pune ACL-urile. Containerele site-urilor-aplicație mutate sunt pornite din nou cu noile căi.
- Terminal în browser (tab-ul „Terminal” al site-ului, fără SSH): serviciul root `hpanel-term` ascultă pe `/run/hpanel-term/term.sock` (0660 root:hpanel). Panelul trimite doar domeniul și slug-ul; root verifică din nou că `hp_<slug>` există cu home-ul exact `/home/<domeniu>` și pornește `hpanel term-child` în namespace-uri noi de mount, PID și IPC. Acolo `/home` e un tmpfs în care se vede doar directorul site-ului, iar `/root`, `/tmp`, `/var/log`, `/etc/hpanel`, `/var/lib/hpanel*`, `/srv/hpanel`, mailul și config-ul OLS sunt acoperite cu tmpfs goale; `/proc` arată doar procesele sesiunii. Apoi renunță la root (setgroups/setgid/setuid) și pornește `bash` ca utilizatorul site-ului, cu limită de 512 procese. Browserul vorbește prin WebSocket pe `/ws/terminal/<id>` (aceeași origine, sesiune de panel, audit „terminal <domeniu>”); o sesiune se închide după 4 ore, maximum 32 deodată. Interfața e xterm.js (MIT), servită din panel.
- Verificat în stiva de dezvoltare cu OLS real: PHP-ul site-ului A rulează ca `hp_a`, poate scrie în propriul site și nu poate citi `/home/b`; jobul cron rulează ca `hp_a` și nu poate lista `/home/b`; panelul gestionează fișierele create de PHP; ștergerea site-ului elimină directorul și utilizatorul.

## Aplicații Node.js și Docker (etapa 2)

- Tipuri noi de site: **Node.js** (imaginea oficială `node:<versiune>-alpine`, codul în `app/`, pornit cu `npm install --omit=dev && npm start`), **Docker** (orice imagine, port intern, variabile de mediu, `data/` montat opțional) și **reverse proxy** (spre orice `host:port`).
- Fiecare aplicație e un container `hpapp-<slug>` pe daemonul Docker rootless al lui `hpapps` (`hpapps-docker.service`, socket `/run/hpapps/docker.sock`, grup `hpapps`). Panelul vorbește direct cu API-ul Docker prin socket (`internal/docker`).
- Portul e alocat de panel (20000–29999) și publicat doar pe `127.0.0.1`; OLS face proxy către el, inclusiv WebSocket.
- Limite per container: 1 GiB RAM, 512 procese, `no-new-privileges`, loguri rotite (10 MB × 3).
- Panelul pune ACL-uri implicite pe `app/`/`data/` (`setfacl`, ca proprietar, fără root) ca root-ul din container (= `hpapps` pe host) să poată scrie, iar panelul să poată șterge ce creează aplicația.
- Docker rootless cere o sesiune systemd a lui `hpapps` (linger) și grupul `root` la pornire (`--group root`, adică `hpapps` pe host): fără ele containerele nu pornesc, iar panelul nu are acces la socket.

## Cloudflare (etapa 2)

- Tokenul se salvează în Setări (verificat la salvare) și stă în baza panelului (0700).
- La crearea unui site (sau cu „Sincronizează DNS”) panelul găsește zona, creează/actualizează A/AAAA pentru `domeniu`, `www` și, dacă e activ aliasul, `panel`/`admin`, cu sau fără proxy (nor portocaliu). Înregistrările create poartă comentariul `hpanel`; la ștergerea site-ului se șterg doar acelea.
- La prima legare a unui domeniu de Cloudflare (creare, „Leagă de Cloudflare”, import) se pornește și „Site-ul răspunde pe orice subdomeniu”: înregistrarea `*` și rutarea ei spre site. O înregistrare `*` existentă nu e atinsă. Nu se aplică site-urilor făcute pe un subdomeniu (`app.domeniu`), nici celor legate dinainte. Se oprește din pagina site-ului.
- Site-urile din Cloudflare primesc certificatul prin **DNS-01** (`acme.sh --dns dns_cf`), deci funcționează și cu proxy-ul Cloudflare pornit.

### Sincronizare DNS în ambele sensuri

- Panelul are două feluri de înregistrări: cele pe care le face singur (gazde, e-mail) și cele din `dns_records` (adăugate de utilizator sau preluate din Cloudflare). Fiecare are în `dns_links` ID-ul din Cloudflare și cum arăta în ambele părți la ultima sincronizare; de acolo se știe care parte s-a schimbat (`internal/sites/cfsync.go`).
- **Panel → Cloudflare:** imediat, la adăugare, modificare sau ștergere. O înregistrare refuzată de Cloudflare nu rămâne nici în panel. Dacă Cloudflare nu răspunde, schimbarea rămâne în panel și se trimite la sincronizarea următoare.
- **Cloudflare → panel:** Cloudflare nu anunță schimbările, deci panelul le verifică la 30 de secunde (mai rar cu peste 30 de zone, ca să rămână sub limita de 1200 de cereri în 5 minute). Ajung și în zona BIND, dacă site-ul are DNS local. Se poate opri din Setări → Cloudflare.
- **Sincronizează tot** (Site-uri sau Setări → Cloudflare; `POST /dns/sync`) leagă și site-urile al căror domeniu e în cont, dar nu erau legate. Ce există deja în Cloudflare nu se suprascrie.
- **Conflicte:** dacă aceeași înregistrare s-a schimbat în ambele părți, rămâne varianta mai nouă. La prima legare rămâne cea din Cloudflare.
- **Ștergeri:** se propagă în ambele sensuri. O înregistrare lipsă din listă se consideră ștearsă doar după ce Cloudflare confirmă, după ID, că nu mai există. Fără token, cu token greșit sau fără IP public nu se șterge nimic.
- **Înregistrările automate** schimbate sau șterse în Cloudflare nu sunt refăcute: panelul le lasă în seama Cloudflare (`dns_released`), iar tabul DNS le arată cu butonul „Restaurează”. Proxy-ul (norul) schimbat în Cloudflare nu contează ca schimbare a înregistrării.
- Rămân doar în Cloudflare: NS, HTTPS, SVCB, TLSA și alte tipuri necunoscute panelului, plus `_acme-challenge` (TXT). Un subdomeniu care e site separat își are înregistrările la acel site.
- Clienții văd înregistrările unui domeniu din Cloudflare, dar doar administratorul le schimbă.
- **Toate înregistrările se pot modifica din tabul DNS**, și cele făcute de panel (`UpdateAutoDNS`). Cu alt nume, tip sau valoare, una automată trece în `dns_released` și devine înregistrare obișnuită, în același loc în Cloudflare (linkul se mută, comentariul devine cel al utilizatorului); dacă Cloudflare o refuză, se revine la cea automată. TTL-ul și proxy-ul țin oricum de Cloudflare, deci schimbarea lor acolo o lasă automată; în zona doar locală orice schimbare o scoate din cele automate. „Restaurează” o dă înapoi panelului. `mail.<domeniu>` nu poate trece prin proxy.
- Formularul e un dialog deschis de server prin `?edit=<id|cheie|new>`; dacă înregistrarea e refuzată, se redeschide cu ce s-a scris (cookie de un minut, ca un link să nu poată precompleta formularul).

### Importul domeniilor din Cloudflare

- Setări → Cloudflare arată domeniile din cont: care sunt în panel, unde duc și unde merge e-mailul lor (`internal/sites/cfimport.go`). Lista se încarcă separat, ca pagina să nu aștepte după Cloudflare.
- Importul are doi pași: planul (`GET /settings/cloudflare/import`) arată fiecare schimbare, iar `POST` o face. Spre deosebire de sincronizare, importul **preia** numele alese: `domeniu`, `www` și subdomeniile bifate ajung o singură înregistrare A/AAAA spre acest server.
- Ce nu se mută rămâne pe serverul vechi. Un CNAME care urma domeniul (`mail`, `ftp`) primește direct adresa veche, iar un MX care ducea la domeniul însuși trece pe `mail.<domeniu>` (sau `mail-vechi.<domeniu>`). E-mailul se mută doar la cerere.
- „Doar creează site-ul” lasă DNS-ul neschimbat, pentru mutarea fișierelor înainte. Domeniul rămâne în listă până e adus aici.
- Un IP public din rețeaua locală e refuzat: domeniul nu s-ar mai deschide din Internet.
- Înregistrările de dinaintea primului import se păstrează (`cf_before:<zonă>`) și se descarcă din listă.

### Reguli de protecție și viteză în Cloudflare

- Alegerea e una singură (`cloudflare_protect`), aplicată pe fiecare domeniu la cerere sau la import (`internal/sites/cfprotect.go`). Regulile panelului au `ref` cu prefixul `hpanel_`; cele ale utilizatorului nu se schimbă și au prioritate.
- Limitele planului Free: 5 reguli WAF proprii, 1 regulă de limitare (doar după cale, 10 secunde), 10 de cache, 10 redirecționări, 10 de antete, fără regex, 4096 de caractere. Când nu mai e loc, lipsesc ultimele, iar pagina spune care.
- **Securitate:** fișiere secrete, programe de atac și xmlrpc.php (blocat); verificare la autentificare; boții refuzați de site; țări (opțional); limită la autentificare; Browser Integrity Check. Cererile serverului însuși și `/.well-known/` trec mereu.
- **Procesare:** HTTPS și TLS 1.2+, antete, cache de 7 zile doar pentru fișierele publice WordPress (`wp-content`, `wp-includes`), fără cache pentru administrare, panel și webmail, HTTP/3, Early Hints, redirecționare www per domeniu.
- „Scoate” șterge doar regulile panelului și pune la loc setările schimbate de el. „Sub atac” și golirea cache-ului sunt butoane separate.
- Modul SSL „Flexible” ar face redirecționări fără sfârșit cu un site pe HTTPS, deci trece pe „Full”, dar numai dacă toate numele aflate în spatele proxy-ului duc la acest server.
- Permisiunile tokenului, pe lângă `Zone:Read` și `DNS:Edit`: Zone WAF, Cache Rules, Single Redirect, Transform Rules, Zone Settings (Edit) și Cache Purge. Dacă lipsește una, restul se aplică, iar pagina o numește.

## Cron, SFTP și backup (etapa 3)

- **Cron**: panelul scrie `/srv/hpanel/cron/jobs.json`; `hpanel-cron.service` (`hpanel cron-daemon`) rulează ca `hpsites`, în directorul site-ului, cu `umask 002`, timeout 1h și ieșirea în `<site>/logs/cron.log`. `php` din PATH e versiunea implicită a serverului. Nu se folosește crontab-ul de sistem.
- **SFTP**: server SFTP integrat în panel (`golang.org/x/crypto/ssh` + `pkg/sftp`), implicit pe portul 2222. Conturile sunt virtuale (în baza panelului, parolă bcrypt și/sau chei publice), fiecare închis prin `os.Root` în directorul unui site. Fără shell, exec, port forwarding sau symlink-uri. Fișierele rămân `hpanel:hpsites`, deci PHP le poate citi. SSH-ul de sistem (22) rămâne doar pentru administratorul serverului.
- **Backup**: restic, cu destinații local (`/var/backups/hpanel/...`), S3 sau Google Drive (prin rclone, configurat din variabile de mediu, fără fișier). Parola repo-ului e generată de panel. Fiecare backup conține fișierele site-ului și câte un dump `mariadb-dump` per bază. Programare zilnică (ora din panel, sau oprit), retenție `--keep-daily/--keep-weekly`. La adăugarea unei destinații panelul o încearcă pe loc, cel mult 40 de secunde, și spune motivul dacă nu merge (cheie greșită, server care nu răspunde). Restaurarea nu suprascrie nimic: merge în `<site>/restore-<data>/`, iar un dump se poate importa apoi din panel. Un restic oprit la mijloc lasă depozitul blocat: înainte de ștergerea copiilor vechi, panelul scoate blocajele rămase (`restic unlock`, doar cele fără proces), iar cât rulează altul așteaptă.

## Prima configurare

Pe un server nou, `install.sh` fără `--hostname` și `--email` construiește binarul și pornește `hpanel setup` (root, pachetele `internal/setup` și `internal/web/setup.go`): o singură pagină, pe portul 8080, cu adresa panelului, e-mailul și parola contului `admin`.

- Pagina cere codul afișat în terminal (50 de biți aleatori, inclus în link). Altfel, oricine găsește portul înaintea administratorului și-ar putea pune parola lui. Codurile greșite sunt verificate pe rând, cu o secundă pauză.
- Doar HTTPS, cu un certificat self-signed care există numai în memorie; amprenta lui e afișată în terminal. Pe același port, `http://` e redirecționat spre `https://`, deci parola nu circulă necriptată.
- Portul e deschis în firewalld (doar runtime) sau ufw cât timp pagina rulează și închis imediat după. La final, firewall-ul panelului îl blochează ca pe orice port care nu e public. Fără răspuns, pagina se oprește după 2 ore.
- Răspunsurile stau în `/etc/hpanel/setup.answers` (root 0600, parola doar ca hash bcrypt) până există contul `admin`, ca o instalare întreruptă să nu întrebe din nou.

Dacă panelul e deja instalat și `install.sh` rulează fără opțiuni, el pornește doar `install/update.sh` și apoi actualizarea sistemului. Cu opțiuni, sau dacă panelul nu răspunde, rulează instalarea completă peste cea existentă, cu opțiunile salvate în `/etc/hpanel/install.args`; cele date acum au prioritate.

## Ștergerea completă

Panel → Setări → Ștergere, sau `sudo /opt/hpanel/bin/hpanel-uninstall` (același fișier ca `install/uninstall.sh`). Scoate tot ce a adus instalatorul și tot ce găzduiește panelul.

- **Codul e al lui root, nu al panelului** (`internal/uninstall`). `hpanel-uninstall-request.service` face un cod de 8 cifre, îl trimite la e-mailul dat la instalare (din `/etc/hpanel/config.json`, pe care panelul nu îl poate schimba) și păstrează doar hash-ul, într-un fișier citit numai de root. Tot root verifică ce s-a scris. O sesiune furată sau un panel compromis nu poate porni singur ștergerea și nici nu poate muta codul pe altă adresă.
- În panel, codul se cere doar cu adresa panelului scrisă de mână, parola contului și 2FA, dacă e activ. E valabil 10 minute, are 5 încercări și se poate cere din nou după un minut. E-mailul spune cine a cerut, de pe ce IP și ce se șterge.
- Limită: panelul e în grupul Exim (pentru carantină), deci cine are deja controlul complet al procesului panelului ar putea citi mesajul în secunda în care stă în coadă. Codul apără de sesiuni furate, parole aflate și greșeli.
- Ștergerea rulează ca `hpanel-uninstall.service`, independent de panel și de SSH. Log: `/var/log/hpanel-uninstall.log`, singurul fișier care rămâne.
- **Ce era înainte rămâne.** La prima instalare, `install.sh` notează în `/etc/hpanel/preinstalled` pachetele, utilizatorii, porturile firewalld și serviciile existente. Dacă MariaDB sau PostgreSQL erau deja pe server, se șterg doar bazele și conturile panelului. Panelurile instalate înainte de această funcție nu au lista: acolo toate serverele de web, baze de date, e-mail și DNS se consideră ale panelului.
- Rămân mereu: sistemul, SSH, uneltele generale (git, curl, Python, gcc), înregistrările din Cloudflare și copiile din S3 sau Google Drive. Un pachet a cărui scoatere ar lua cu el SSH, sudo, kernelul sau rețeaua nu se scoate.
- `--keep-backups` (sau bifa din panel) păstrează `/var/backups/hpanel` și scrie acolo parolele depozitelor restic, în `PAROLE.txt` (root 0600); fără ele copiile nu se pot citi.
- `--no-otp`, doar din linia de comandă: pentru un server care nu poate trimite e-mail. În locul codului se scrie adresa panelului. Nu slăbește nimic: cine e root poate șterge oricum orice.

## PHP per site

La o instalare nouă se instalează doar cel mai nou lsphp, folosit implicit de toate site-urile. La actualizări versiunea rămâne aceeași și primește patch-uri (la rularea installerului și noaptea, prin `hpanel-os-update.service`). Se trece la alta doar cu `--php-upgrade` sau când versiunea a dispărut din repo.

Pachetul `openlitespeed` depinde de un PHP mai vechi (acum `lsphp83`), pe care panelul nu îl folosește. `install/php/ols-php.sh` face pe server un pachet gol, `hpanel-ols-php`, care declară acele nume (`Provides`), deci apt și dnf nu îl mai aduc, nici la actualizările OLS. Pe serverele care îl au deja, e scos dacă niciun site nu l-a ales și nu e în `--php-extra`. Pe Debian/Ubuntu, `admin_php` (consola proprie a OLS, închisă de firewall) e deviat cu `dpkg-divert` spre PHP-ul panelului.

Alte versiuni se instalează cu `--php-extra 8.5`, iar panelul le detectează din `/usr/local/lsws/lsphpXY/bin/lsphp`. Un administrator alege pe pagina site-ului versiunea și `disable_functions`. Acestea ajung în vhost-ul OLS (`path` al extprocessor-ului și `php_admin_value`). Panelul acceptă doar nume de funcții valide, maxim 100.

Procesele lsphp detașate supraviețuiesc unui restart grațios al OLS. De aceea numele socket-ului LSAPI conține un hash al binarului și al setărilor: la o schimbare, OLS pornește un proces nou, iar cel vechi se oprește când e inactiv. Cron-ul site-ului primește în PATH directorul aceleiași versiuni. Daemonul cron acceptă doar `/usr/local/lsws/lsphpNN/bin`.

Toate extprocessor-ele PHP (site-uri, webmail, phpMyAdmin) au `persistConn 0`. OLS are câte un worker pe CPU și fiecare își păstrează conexiunile inactive, iar o conexiune inactivă ocupă un proces PHP. Cu `persistConn 1` și 10 procese, o rafală de cereri le ocupa pe toate, iar cererile următoare rămâneau agățate.

### Extensii și php.ini per site

PHP citește fișierele `.ini` suplimentare dintr-un singur director, pe care variabila `PHP_INI_SCAN_DIR` îl poate înlocui. Panelul scrie câte unul pentru fiecare site PHP, `/srv/hpanel-php/<utilizatorul site-ului>/conf.d/` (`internal/phpext`), iar vhost-ul OLS pornește lsphp cu el. În ordine:

1. fișierele `.ini` ale extensiilor active, copiate din pachetele versiunii PHP a site-ului;
2. `zz-1-server.ini`: valorile implicite ale serverului (Setări → PHP);
3. `zz-2-site.ini`: valorile site-ului (site → PHP).

Directorul e al panelului; utilizatorul site-ului îl poate doar citi. Hash-ul conținutului intră în numele socket-ului LSAPI, deci o schimbare pornește procese noi doar pentru site-ul respectiv. Cron-ul și terminalul site-ului folosesc aceeași versiune și același director.

- **Ce extensii există** se află de la PHP: `php -n` spune ce e compilat în el (pe Ubuntu/Debian vreo 50, mereu active), iar o rulare cu toate pachetele dă versiunile, dependențele și directivele cunoscute. Răspunsul se păstrează până se schimbă pachetele.
- **Ce e activ**: extensiile din pachete, fără cele rare sau costisitoare (lista `optional` din `phpext.go`: apcu, memcached, ldap, imap, ionCube, tidy…). Baza ține doar diferențele (`+apcu,-redis`), întâi ale serverului, apoi ale site-ului, deci o schimbare a implicitelor ajunge și la site-urile care nu au ales altceva. Extensiile cerute de altele se pornesc singure și nu pot fi oprite cât sunt cerute.
- **Verificare la salvare**: panelul pornește PHP cu exact acele extensii și refuză combinația dacă una nu se încarcă. La verificare nu intră valorile php.ini ale site-ului, fiindcă rulează ca panelul.
- **php.ini**: textul e citit și scris din nou de panel, linie cu linie. Sunt refuzate directivele necunoscute de PHP, cele pe care panelul le fixează pentru izolare (`open_basedir`, `session.save_path`, `upload_tmp_dir`, `sys_temp_dir`, `sendmail_path`, `mail.*`) și cele care încarcă cod (`extension`, `zend_extension`, `ffi.*`, `opcache.preload`). `disable_functions` rămâne la administrator, la fel și extensia FFI, care le-ar ocoli pe toate.
- Webmailul și phpMyAdmin folosesc directorul `server/`, cu extensiile implicite, indiferent ce s-a schimbat pentru site-uri.
- Dacă PHP nu răspunde la întrebări, site-ul pornește cu configurația serverului, ca înainte, iar tab-ul PHP spune de ce.

Instalatorul pune toate extensiile din repo-ul LiteSpeed pentru versiunile instalate; una care nu se poate instala e sărită.

PHP rulează doar în site-urile PHP și CMS. În celelalte tipuri (HTML static, Python, Rust, proxy, Node.js, Docker) vhost-ul are `enableScript 0`: altfel un fișier `.php` ar fi executat de handlerul global OLS ca `hpsites`, utilizator care poate citi fișierele tuturor site-urilor. Un `.php` de acolo răspunde 403.

### Memoria PHP

Un site fără vizite nu ține PHP în memorie: procesele lsphp se opresc după 60 de secunde fără cereri, iar cel care le pornește după alte 240 (`LSAPI_MAX_IDLE`, `LSAPI_PGRP_MAX_IDLE`). Înainte, `LSAPI_AVOID_FORK` le păstra pe toate pentru totdeauna: 20 de site-uri vizitate o dată ocupau 300-320 MB, acum 0. Prima cerere după o pauză durează cu circa 30 ms mai mult. La actualizare, instalatorul închide procesele rămase de la versiunile vechi.

## OpenLiteSpeed sau NGINX

Măsurat pe aceeași mașină (3 procesoare pentru server, al patrulea pentru vizitatori), același WordPress 6.7, aceeași bază de date, același `open_basedir`:

| Cereri pe secundă | OpenLiteSpeed + lsphp | NGINX + PHP-FPM |
|---|---|---|
| Fișier static | 80.000 | 66.000 |
| PHP minimal | 30.000 | 36.000 |
| WordPress, făcut de PHP | 52-54 | 58-59 |
| WordPress, din cache de pagini | 54.000 | 54.000 |

Rămâne OpenLiteSpeed:

- Diferența la WordPress vine din binarul PHP (cel al distribuției e compilat altfel), nu din serverul web. Un cache de pagini aduce de sute de ori mai mult și e la fel de rapid în ambele.
- `.htaccess` merge direct. Pe NGINX, regulile fiecărui site (permalink-uri, redirecturi, interdicții ale pluginurilor de securitate) ar trebui traduse, iar una netradusă poate lăsa public un fișier pe care site-ul îl crede protejat.
- Fiecare site are deja procesul PHP propriu, cu utilizatorul lui și cu OPcache separat. La PHP-FPM, pool-urile împart aceeași memorie OPcache, iar masterul pornește ca root ca să schimbe utilizatorul.
- Ambele servere deodată ar însemna două configurații, două seturi de patch-uri și un salt în plus la fiecare cerere, fără câștig.

## Cache de pagini

Serverul web păstrează paginile gata făcute ale unui site PHP și le trimite fără PHP și fără baza de date (`internal/pagecache`, `internal/sites/pagecache.go`; modulul `cache` din OpenLiteSpeed). Se pornește din site → Viteză, și de clienți. Site-urile WordPress noi pornesc cu el activ (Setări → PHP), cele existente rămân cum erau.

O pagină se păstrează doar dacă e aceeași pentru toți. Decid două verificări, iar una singură ajunge ca să o refuze:

1. **Cererea**, în regulile vhost-ului: doar GET și HEAD, fără parametri în adresă, fără `Authorization`, fără cookie-uri necunoscute. Sunt trecute cu vederea doar cele de statistică și de acord pentru cookie-uri, plus cele scrise în panel; numele care țin de sesiune, autentificare sau coș sunt refuzate și acolo. Cine nu trece de reguli primește mereu pagina făcută de PHP, chiar dacă există una păstrată.
2. **Răspunsul**, într-un fișier PHP care rulează înaintea aplicației (`auto_prepend_file`, `/srv/hpanel-php/<utilizator>/web/cache.php`, scris de panel, doar citit de site): refuză paginile care pornesc o sesiune, trimit cookie-uri, au `no-store` sau `private`, alt cod decât 200, alt tip decât HTML, o eroare PHP, un cod CSP de unică folosință sau sunt trimise pe bucăți. Un `auto_prepend_file` propriu al site-ului rulează în continuare.

- **Variante**: http și https, telefon, tabletă și calculator au fiecare pagina lor.
- **Golire**: la WordPress, orice schimbare (articol, comentariu, meniu, temă, plugin, setări) golește tot cache-ul site-ului înainte ca pagina de răspuns să ajungă la autor. La alte aplicații, un formular trimis de cineva cu cookie-uri face același lucru; restul expiră după durata aleasă (implicit 5 minute, 1 oră la WordPress). Deploy-ul din Git și butonul din panel golesc și ele.
- **Cum golește panelul**: OLS ține lista paginilor și în memorie, deci ștergerea fișierelor nu ajunge. Panelul cere prin serverul web o adresă cu un cod de unică folosință, `/.well-known/hpanel-cache/<cod>`, iar răspunsul lui poartă antetul `X-LiteSpeed-Purge: *`. Un cod necunoscut primește 404.
- **Izolare**: fiecare site are directorul lui, `/var/cache/hpanel-pages/<slug>`, împărțit doar cu subdomeniile lui. Depozitul comun al OLS nu e folosit: o golire ar șterge paginile tuturor. Cu cache-ul oprit, site-ul are un al doilea director (`<slug>-app`), folosit doar dacă aplicația cere singură păstrarea (pluginul LiteSpeed Cache).
- **Limite**: 256 MB și 20.000 de pagini pe site; peste ele, cache-ul site-ului se golește.
- **Directive evitate**: `enableCache 1` din OLS păstrează și pagini cu `Cache-Control: no-store`, deci nu e folosit nicăieri; păstrarea se cere doar din PHP, pagină cu pagină.
- **Măsurare**: „Măsoară viteza” cere pagina o dată fără cache și apoi din cache și spune de ce o pagină nu se păstrează.

## Domenii și subdomenii

Fiecare domeniu al unui site are folderul lui în `public_html/`:

```
/home/edoc.md/public_html/edoc.md        domeniul principal (și www.)
/home/edoc.md/public_html/sub.edoc.md    subdomeniu
/home/edoc.md/public_html/alt.md         alt domeniu în același site (și www.)
```

- Subdomeniile se creează din pagina **Site-uri** → „Subdomeniu nou” (și de clienți, pentru site-urile lor) sau din tab-ul **Domenii** al site-ului; alt domeniu îl adaugă doar administratorul. Sunt în tabela `site_hosts`, codul e în `internal/sites/hosts.go`. Un nume folosit deja (de alt site, `www.`, `panel.`, `admin.`, `webmail.`) e refuzat, și la „Site nou”.
- Fiecare are vhost propriu (`site_<slug>-h<id>`), cu loguri separate (`logs/<gazdă>-access.log`), dar același utilizator Linux, `open_basedir`, versiune PHP, baze de date, backup și carantină ca site-ul. Oprirea și repornirea se fac pentru tot site-ul sau pentru un singur domeniu (`site_hosts.stopped`, `sites.domain_off`); când se oprește ultimul, e oprit tot site-ul. Carantina și pauza pentru vulnerabilități opresc mereu tot, iar la sfârșitul lor domeniile oprite separat rămân oprite. PHP rulează doar dacă site-ul e PHP; subdomeniile unei aplicații (Node.js, Python, proxy…) sunt statice. O aplicație pe un subdomeniu are site-ul ei, cu numele complet al subdomeniului (vezi „Instalare”).
- **Pagina fiecărui domeniu** (`internal/web/hostview.go`, `internal/sites/hostapps.go`): `/sites/{id}?host=<subdomeniu>` e pagina unui singur domeniu, iar fără `host` e a domeniului principal. Antetul (titlu, SSL, Repornește, Oprește, Deschide) și meniul țin doar de domeniul deschis. „Dezvoltare” arată numai ce există acolo: WordPress, Laravel, Git (domeniul în care scrie deploy-ul), Docker. Ce nu e instalat se adaugă din „Instalare”. Pe un subdomeniu, setările întregului site (PHP, cron, backup, SFTP, DNS, e-mail…) stau în grupul „Comune cu <domeniu>” și deschid pagina domeniului principal. „Alt domeniu” listează toată familia, inclusiv site-urile separate de pe subdomenii. În managerul de fișiere, domeniul e cel al folderului deschis. Un formular se întoarce la domeniul paginii din care a plecat (`keepHost`, după Referer).
- **Instalare** (`internal/sites/install.go`, Dezvoltare → Instalare, `/sites/{id}/install`): se alege domeniul, un subdomeniu existent sau unul nou, apoi tipul, cu aceleași câmpuri ca la „Site nou”. PHP, HTML și Laravel rămân în site. Orice altceva pe un subdomeniu (OpenCloud, WordPress, Node.js, Python, Rust, Docker, proxy) devine un site separat, cu utilizatorul lui Linux: subdomeniul iese din site-ul părinte, noul site îi ia DNS-ul (Cloudflare sau zona locală a părintelui), certificatul wildcard și clienții, iar dacă nu se poate crea, subdomeniul revine. Pe domeniul principal al unui site PHP sau HTML se schimbă doar tipul site-ului; subdomeniile, e-mailul, DNS-ul și bazele rămân. Nimic nu se instalează peste fișiere, redirecționări, deploy-uri Git sau proiecte Docker existente, nici pe un domeniu oprit. Un client poate instala doar ce rămâne în site-ul lui. Site-urile de pe subdomenii apar în Prezentarea site-ului părinte, iar OpenCloud și în meniul lui Dezvoltare.
- DNS: subdomeniile intră singure în zona Cloudflare sau locală a site-ului; pentru alt domeniu se bifează Cloudflare la adăugare.
- SSL: un subdomeniu folosește certificatul domeniului său (vezi „SSL”); un domeniu suplimentar are certificatul lui.
- Ștergerea păstrează folderul, dacă nu se bifează „șterge și folderul”. File managerul refuză ștergerea sau redenumirea folderului unui domeniu, iar unul dispărut (SFTP) se reface la următoarea aplicare a configurației.
- **Redirecționare** (`internal/ols/redirect.go`, `internal/sites/redirect.go`, tabela `site_redirects`; butonul din tab-ul Domenii sau câmpul opțional la crearea unui domeniu): toți vizitatorii unui domeniu ajung la altă adresă, cu 302 sau 301. Implicit orice pagină duce exact la adresa scrisă; opțional se păstrează pagina cerută și parametrii ei. Se aplică separat fiecărui domeniu, cu `www.` și wildcard-ul lui. Răspunde direct OLS, fără PHP, fără `.htaccess` și fără pasul prin HTTPS; `/.well-known/acme-challenge/` rămâne servit, deci certificatul se reînnoiește. Fișierele rămân, iar un domeniu oprit arată pagina de suspendare. O adresă care duce înapoi la același domeniu, direct sau prin alte redirecționări din panel, e refuzată.
- **Golire** (`internal/sites/empty.go`, butonul din tab-ul Domenii): șterge fișierele unui domeniu, secretele mutate din el în `private_html/din_public/` și bazele de date bifate, apoi pune pagina de bun venit. Domeniul, SSL, DNS, e-mailul, setările, backup-urile și celelalte domenii rămân. Se confirmă scriind numele domeniului. Fișierele trec întâi în `tmp/`: dacă nu se poate șterge nicio bază, revin la loc. Nu rulează în timpul unui import sau deploy din Git. La aplicații (Node.js, Python, proxy…) lipsește pe domeniul principal, fiindcă fișierele lor nu sunt în folderul lui.
- **Drepturi**: un program al site-ului poate face directoare 0755, în care panelul nu poate șterge. Înainte de golire și când o ștergere, redenumire sau mutare e refuzată, serviciul root îi dă panelului acces (`siteusers.Access`). Resturile `tmp/golire-*` ale unei goliri neterminate se șterg automat după o oră.
- **Mutarea fișierelor** (`internal/sites/move.go`, din managerul de fișiere): se mută tot ce e selectat sau nimic, fără suprascriere. Secretele urmează fișierele; mutate în afara `public_html/`, revin ca fișiere obișnuite. Folderele domeniilor și directoarele principale nu se mută.
- **Copierea și ștergerea mai multor fișiere** (`internal/sites/copy.go`): tot sau nimic, fără suprascriere. Copia se face în `tmp/copiere-…` și apare în destinație abia când e completă; în același director primește numele `…-copie`. Un secret mutat în `private_html/` primește propria copie, tot privată, iar linkurile duc unde duceau sau la copia a ceea ce s-a copiat odată cu ele. Ștergerea în grup refuză directoarele principale, folderele domeniilor și `private_html/din_public`. Ce durează peste un minut continuă în fundal, cu notificare la sfârșit.
- **Arhivarea și dezarhivarea** (`internal/sites/archive.go`, `internal/files/archive.go`): `.zip` și `.tar.gz` la creare, plus `.tar` la dezarhivare. Conținutul se pregătește în `tmp/copiere-…` și apare când e complet. La dezarhivare directoarele existente se completează, iar fișierele existente se înlocuiesc doar cu bifa „Înlocuiește”. O arhivă făcută în `public_html/` nu conține fișierele secrete și nimic din `private_html/`; în alt loc, secretele intră cu conținutul lor.
- **Ce bază folosește fiecare domeniu**: coloana `databases.host` (scrisă la instalarea WordPress), iar când e goală, numele bazei căutat în fișierele de configurare obișnuite ale fiecărui domeniu (`wp-config.php`, `.env`, `config.php`…). O bază fără domeniu găsit sau folosită de mai multe apare la golire nebifată; una a altui domeniu nu apare și e refuzată.
- Git: directorul țintă poate fi folderul oricărui domeniu al site-ului.
- **Site-urile create înainte** rămân servite din `public_html/` (coloana `domain_dir` = 0); folderele subdomeniilor sunt refuzate pe domeniul principal. Butonul din tab-ul Domenii mută fișierele în `public_html/<domeniu>`, împreună cu ținta Git și fișierele secrete, și pune totul la loc dacă ceva eșuează.

## Site-uri Python (Django, Flask, FastAPI)

Merg ca site-urile PHP: direct pe server, fără Docker, cu utilizatorul Linux al site-ului (`hp_<slug>`). Cer câte un utilizator pe site, deci nu există cu `--shared-sites-user`.

- **Versiuni**: python3 al distribuției plus cele mai noi două versiuni stabile (`--python 3.14,3.13` alege altele, `--no-python` renunță). Sunt build-urile python-build-standalone, instalate cu uv (care verifică SHA-256) în `/opt/hpanel/python`, ale lui root. Reparațiile (3.14.x) vin la fiecare actualizare. Cea mai nouă e implicită la un site nou, iar versiunile vechi nu se șterg.
- **Cine pornește aplicația**: panelul scrie lista în `/var/lib/hpanel/run/pyapps.json`. `hpanel-python.service` (root, doar cu `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`, `CAP_DAC_READ_SEARCH`) o citește, o validează din nou, verifică utilizatorul (home exact `/home/<domeniu>`) și pornește `hpanel py-exec` ca acel utilizator. Root nu atinge fișierele site-ului.
- **Instalarea** se face ca utilizatorul site-ului: `~/venv`, apoi `app/requirements.txt` (sau `pyproject.toml`), serverul dacă lipsește (gunicorn pentru WSGI, uvicorn pentru ASGI) și comanda opțională de după instalare (de ex. `migrate` și `collectstatic`). Se repetă la schimbarea versiunii, la „Reinstalează pachetele” și la un deploy din Git.
- **Pornire**: automată (caută `manage.py`/`wsgi.py`/`asgi.py`, apoi obiectul Flask sau FastAPI din `app.py`, `main.py` etc.), WSGI, ASGI sau o comandă proprie care ascultă pe `127.0.0.1:$PORT`.
- **Portul** (20000–29999, doar loopback) e deschis de daemon și dat aplicației ca socket, deci alt utilizator nu îl poate lua. Cât aplicația e oprită, daemonul răspunde cu o pagină 503. La comanda proprie aplicația deschide singură portul, iar între oprire și pornire el e liber câteva clipe.
- **Căderi**: repornire după 1 s, 2 s, 4 s … maximum 60 s. O instalare eșuată nu se reia până nu schimbi ceva. Starea și mesajul apar în tab-ul „Aplicație”, jurnalul în „Loguri” (`/var/log/hpanel-python/<domeniu>.log`, 5 MB plus o copie).
- **Limite**: 512 procese și 1 GiB de memorie pe site, prin cgroup v2. Fără cgroup v2 rămâne doar limita de procese.
- **Fișiere statice**: directoarele alese din `app/` sunt servite direct de OLS la `/static/` și `/media/`.
- `venv/` nu intră în backup. În terminalul site-ului, `python` și `pip` sunt cele din `venv/`; în cron se scrie `venv/bin/python`.
- Pachetele fără wheel pentru versiunea aleasă se compilează la instalare. Compilatorul C vine odată cu Rust (cu `--no-rust` serverul nu are compilator, iar ele eșuează), dar multe cer și biblioteci de sistem. O versiune Python mai veche rezolvă de obicei.

## Site-uri Rust (Axum, Actix, Rocket)

Același principiu și același serviciu ca la Python (`hpanel-python.service`, `/var/lib/hpanel/run/pyapps.json`): programul rulează direct pe server, cu utilizatorul site-ului. Diferențele:

- **Compilatorul** e cel mai nou Rust stabil, build-ul oficial, instalat cu rustup în `/opt/hpanel/rust`, al lui root. Descărcarea o face un utilizator fără drepturi. Se actualizează odată cu panelul; un Rust nou compilează și proiectele vechi, de aceea nu există o versiune per site, iar `rust-toolchain.toml` e ignorat. Vin și gcc, make și fișierele OpenSSL. `--no-rust` renunță la toate. Sub 3 GB liberi în `/opt`, instalarea e sărită cu un avertisment.
- **Compilarea** rulează ca utilizatorul site-ului: `cargo build --release` în `app/`, cu `~/build` ca director de lucru. Are cgroup separat (3 GiB), prioritate mică la procesor și e prima oprită când serverul rămâne fără memorie. Programul e copiat în `~/build/hpanel/`.
- **Versiune nouă** („Compilează din nou” sau deploy din Git): cea veche răspunde cât se compilează, apoi e înlocuită. Dacă noua nu se compilează, cea veche rămâne, iar panelul arată eroarea.
- **Portul**: aplicația ascultă singură pe `127.0.0.1:$PORT` (pentru Rocket sunt puse `ROCKET_ADDRESS` și `ROCKET_PORT`). Panelul spune când nu ascultă nimeni acolo.
- **Pornire**: proiectul cargo (câmpul „Program” alege binarul când sunt mai multe; altfel contează `default-run`) sau o comandă proprie, de exemplu un program compilat în altă parte.
- `build/` și `.cargo/` nu intră în backup. Un proiect ocupă de obicei între câteva sute de MB și câțiva GB în `build/`; directorul poate fi șters, următoarea compilare îl reface. În terminalul site-ului `cargo` e disponibil când există `app/Cargo.toml`.

## Antispam

rspamd rulează ca utilizatorul lui (`_rspamd`) și ascultă doar pe 127.0.0.1 (11333 pentru scanare, 11334 pentru interfață, cu parolă aleatorie). Folosește Redis/Valkey local pentru Bayes și greylisting. Exim îl întreabă la DATA doar pentru mailul primit (nu pentru clienții autentificați sau serviciile locale), în funcție de acțiunea rspamd:

- `reject` (scor 15): mesajul e respins.
- `soft reject` (greylisting, de la 4): serverul care trimite primește 451 și trebuie să încerce din nou.
- `add header` (de la 6): mesajul primește `X-Spam-Flag: YES`.
- Orice mesaj scanat primește `X-Spam-Score`, `X-Spam-Bar` și `X-Spam-Action`. Antetele cu aceste nume venite din afară sunt șterse.

Dacă rspamd nu răspunde, mailul trece nescanat (`defer_ok`). Pragurile sunt în `/etc/rspamd/local.d/actions.conf`. Panelul nu are acces la rspamd.

## E-mailul trimis de site-uri: limite și carantină

Exim aplică limite pentru ce trimite codul site-urilor: `sendmail` apelat de PHP `mail()` sau de cron (ACL-ul `acl_not_smtp`; site-ul e găsit după utilizatorul Linux `hp_<slug>`, altfel după domeniul expeditorului) și SMTP fără autentificare pe 127.0.0.1 (pluginuri SMTP, PHPMailer; după domeniul expeditorului). Limitele vin din `<mail dir>/outsites`, scris de panel și citit la fiecare mesaj (fără reload): destinatari pe oră, pe zi, într-un mesaj, plus o limită zilnică separată pentru expeditorii **tranzacționali** (facturi, rezervări) permiși de admin pe fiecare site. Un mesaj tranzacțional trece pe limita lui doar dacă rspamd îl găsește curat (`no action`); spamul nu e scutit niciodată, iar fără rspamd nimic nu e tratat ca tranzacțional.

Mesajul peste limită, cel cu scor rspamd de respingere și tot ce trimite un site aflat deja în carantină e **înghețat** în coadă (`control = freeze/no_tell`, antet `X-HPanel-Hold` cu motivul). Panelul e în grupul Exim, deci admin Exim fără root: la 30 de secunde citește coada (`exim -bp`, `-Mvh`), iar un site cu mesaje reținute intră în carantină: e oprit (pagina „suspendat”), tot mailul lui rămâne reținut, fișierele sunt verificate (ClamAV dacă e instalat și scripturile modificate în ultimele 3 zile) și adminul primește notificare pe e-mail și Telegram. Din pagina **Carantină e-mail** adminul vede mesajele, apoi eliberează site-ul alegând să trimită sau să șteargă ce a fost reținut; contoarele site-ului pornesc de la zero (`gen` nou în cheia ratelimit). Clientul nu poate porni un site aflat în carantină. Mesajele înghețate se șterg singure după 7 zile (`timeout_frozen_after`). Limitele Exim sunt rate netezite (aproximative), nu un contor exact.

Exim e setuid, iar serviciul panelului are `NoNewPrivileges`, deci panelul nu poate livra sau șterge direct mesaje din coadă. Trimite o cerere `exim-queue` la `hpanel service-apply` (root), care validează ID-urile și acceptă cel mult 100 pe cerere. Mesajele se tratează înainte de pornirea site-ului; dacă nu reușește, eliberarea e refuzată, altfel site-ul ar reintra imediat în carantină. Un site oprit răspunde cu 503, nu 200, ca motoarele de căutare să nu indexeze pagina „suspendat”.

Limită cunoscută: mailul trimis prin SMTP local cu un domeniu de expeditor care nu e al niciunui site, sau de site-uri care împart utilizatorul `hpsites` și folosesc un expeditor străin, nu poate fi atribuit unui site și nu are limite.

### Trimiterea fără autentificare

Un site spart trimite spam de obicei prin PHP `mail()`, SMTP pe 127.0.0.1 sau direct spre serverele altora. De aceea ce pleacă de pe server fără parolă ajunge doar la administrator (adresa de la instalare și adresele hostname-ului, care merg tot la el). Orice alt destinatar, inclusiv o căsuță de aici, cere autentificare.

- Exim citește `<mail dir>/noauth_to`, scris de panel: adresa administratorului, sau `all` când comutatorul din **Carantină e-mail** e oprit. La o instalare nouă fișierul pornește cu `all`, până pornește prima dată panelul.
- **Panelul** se autentifică și el (linkuri de intrare, coduri, date de căsuțe, notificări către clienți), cu o cheie din `<mail dir>/panel_key` pe care o pot citi doar el și Exim, prin mecanismul propriu `X-HPANEL`, oferit doar pe loopback.
- **Site-urile** folosesc o căsuță (poate fi una care doar trimite): `127.0.0.1`, port 587 sau 25, fără criptare, adresa și parola ei. Pe loopback parola nu poate fi ascultată și nu depinde de certificat sau de NAT. Se aplică limita de 300 de destinatari pe oră a căsuței.
- Prin SMTP refuzul e un 550. La `sendmail` mesajul e aruncat cu cod de ieșire 1 (PHP `mail()` întoarce `false`), nu refuzat: Exim ar trimite altfel refuzul, cu tot cu conținut, la un expeditor ales de script. Root și Exim însuși (bounce-uri) nu sunt limitați.
- Refuzurile apar în Jurnal e-mail, un rând pe oră pentru fiecare site. Proprietarul și administratorul sunt anunțați la primul refuz după 24 de ore de liniște. Un refuz nu duce la carantină.
- Firewall-ul lasă doar root și Exim să se conecteze la portul 25 al altor servere (lanțul `output` din tabelul `hpanel`), ca un script să nu ocolească Exim. 465 și 587 rămân deschise. Fără firewall administrat (`--firewall none`) această parte lipsește, iar cu `--no-mail` Exim rămâne cu configurația distribuției, fără restricție.

## Jurnalul de e-mail și analiza de spam

Pagina **Jurnal e-mail** (admin) arată tot ce se expediază de pe server; din pagina site-ului, proprietarul vede doar ce ține de site-ul lui. Se păstrează metadatele (expeditor, destinatari, subiect, scor, răspunsul serverului destinatar), niciodată conținutul, implicit 30 de zile și cel mult 500.000 de mesaje.

- **Sursa** e jurnalul principal Exim, citit de panel (`internal/outmail/log.go`) fără root, prin ACL-ul de fișier pe care îl are deja Protecția. Fiecare mesaj plecat de aici primește din ACL-uri o linie `hpanel-out` cu site-ul, scorul rspamd, motivul reținerii, scriptul PHP (`mail.add_x_header`; antetul e scos înainte de trimitere) și directorul din care a fost apelat `sendmail`. Restul vine din liniile obișnuite Exim. Poziția citită se salvează odată cu mesajele, deci repornirea panelului și rotația jurnalului nu pierd nimic.
- **Expeditorii** sunt de trei feluri: site (codul lui), căsuță (webmail sau program de e-mail) și server (notificări, sistem, sau SMTP local cu un domeniu care nu e al niciunui site: așa se vede și mailul care nu poate fi atribuit).
- **Analiza** (`internal/outmail/analyze.go`) rulează în fiecare minut pe ultimele 24 de ore ale fiecărui expeditor activ. Semnele dau puncte: conținut de spam (rspamd de la 10; un `mail()` simplu are deja vreo 6), refuzuri ca spam sau IP blocat, adrese inexistente, același subiect către multe adrese, volum mult peste obișnuit, expeditor din alt domeniu, căsuță peste limita pe oră. De la 3 puncte e suspect (alertă și notificare), de la 8 trimite spam: site-ul intră automat în carantină, dacă opțiunea nu e oprită. Volumul singur nu ajunge la 8. Expeditorii tranzacționali nu sunt judecați după volum.
- O alertă închisă de admin sau o eliberare din carantină înseamnă că mesajele de până atunci nu se mai judecă. O alertă se închide singură după 6 ore de liniște.
- Căsuțele nu sunt blocate automat, doar limitate la 300 de destinatari pe oră (și din webmail); alerta recomandă schimbarea parolei.

## phpMyAdmin și pgAdmin

În pagina site-ului, la Baze de date, fiecare bază are un buton: phpMyAdmin pentru MariaDB, pgAdmin 4 pentru PostgreSQL. Nu cer a doua parolă și nu au o adresă publică proprie.

- Totul trece prin panel, la `/dbadmin/<id>/` (`internal/web/dbadmin.go`). La fiecare cerere panelul verifică sesiunea și dreptul utilizatorului asupra bazei, apoi trimite cererea mai departe împreună cu contul bazei. Cine pierde accesul la site îl pierde imediat și aici. Browserul nu vede parola, iar sesiunea panelului nu ajunge la unelte.
- Contul e `<bază>-panel`, separat de cel al site-ului, a cărui parolă nu e stocată nicăieri. Are drepturi doar pe baza lui. Parola e derivată (HMAC) dintr-o cheie din baza panelului. Importul bazelor folosește același cont cu aceeași parolă (`DBToolAccess`), deci nu întrerupe phpMyAdmin sau pgAdmin. Butonul din panel reface contul la fiecare deschidere, dacă parola lui a fost schimbată între timp. În PostgreSQL contul devine la conectare rolul site-ului (`SET role`), deci tabelele create aparțin site-ului. În MariaDB contul rămâne până la ștergerea bazei, fiindcă view-urile, triggerele și rutinele create în phpMyAdmin îl au ca DEFINER.
- **phpMyAdmin** (`install/phpmyadmin/`, `--no-phpmyadmin`): PHP ca `hppma`, servit de OLS doar pe `127.0.0.1:887`. Portul e sub 1024, ca un site să nu-l poată ocupa cât repornește OLS. Cererile fără secretul panelului primesc 403.
- **pgAdmin 4** (`install/pgadmin/`, `--no-pgadmin`): mediu Python în `/opt/hpanel/pgadmin`, rulat ca `hppgadmin` fără rețea, la un socket Unix pe care îl deschide doar panelul. systemd îl pornește la prima cerere (`hpanel-pgadmin.socket`) și se oprește singur după 20 de minute fără activitate. Limita de memorie e 700 MB. Fiecare bază are propriul cont pgAdmin, iar o sesiune a altei baze e refuzată.
- În pgAdmin-ul comun lipsesc intenționat adăugarea altor servere, PSQL, Backup/Restore, Import/Export și Maintenance: acestea rulează `psql` pe server, iar un fișier pregătit poate executa comenzi ca `hppgadmin`, care are parolele tuturor bazelor.
- **Acces complet, 10 minute** (`internal/web/dbfull.go`, butonul „Acces complet”): după o nouă confirmare (cod 2FA; altfel parola, sau cod pe e-mail la clienții care intră prin link) baza primește un pgAdmin temporar cu toate aceste unelte, la `/dbadmin/<id>-full/`. Rulează în `hpanel-pgadmin-full@N` (4 locuri), ca utilizator temporar propriu, fără rețea, și primește doar parola acelei baze, deci comenzile de shell din `psql` nu ajung la altceva. systemd îl oprește cu tot ce a pornit (`RuntimeMaxSec`), iar fișierele lui dispar. Accesul e legat de sesiunea care l-a deschis. Un loc eliberat nu se dă altei baze încă 11 minute, cât ar putea trăi ultima instanță.
- Regulile de atac și scanare din Protecție nu se aplică la `/dbadmin/<id>/` (SQL-ul în adresă e normal acolo). Limita de cereri rămâne.
- Limită cunoscută: uneltele au aceeași origine ca panelul. CSP-ul le lasă să comunice doar cu adresa bazei lor, dar nu înlocuiește un domeniu separat.

## Webmail

SnappyMail (ultima versiune publicată, verificată la fiecare rulare a installerului) e instalat de `install/webmail/setup-webmail.sh`. Se poate dezactiva cu `--no-webmail` și lipsește cu `--no-mail`.

**De ce SnappyMail.** Măsurat pe același server, cu același PHP 8.6 și aceeași căsuță de 5000 de mesaje (Chromium, mediana a 3 rulări; date comprimate):

| | Roundcube 1.7.7 | SnappyMail 3.3.3 | Cypht 2.15 | Afterlogic 9.8.8 |
|---|---|---|---|---|
| Pagina de login, date descărcate | 371 KB | 180 KB | 430 KB | 1558 KB |
| De la login la lista de mesaje | 0,43 s, 334 KB | 0,23 s, 169 KB | nemăsurat | nemăsurat |
| Cereri HTTP până la listă | 38 | 16 | | |
| Deschiderea unui mesaj | 0,25 s, 16 cereri | 0,39 s, 1 cerere | | |
| Cereri PHP pe vizită | 32 (și fișierele statice trec prin PHP) | 19 | | |
| Memorie maximă cerută de un script PHP | 2,2 MB | 0,9 MB | | |

La deschiderea unui mesaj, 0,3 s din timpul SnappyMail sunt o pauză voită din interfața lui (așteaptă să vadă dacă utilizatorul trece la alt mesaj); serverul răspunde în 0,05 s. Cypht și Afterlogic au fost comparate doar la pagina de login: configurarea de test nu a ajuns la lista de mesaje. Un webmail propriu nu merită riscul: partea grea e curățarea HTML-ului din mesaje străine, unde o greșeală dă acces la căsuță.

- Codul e în `/opt/hpanel/webmail/snappymail-<versiune>` (al lui root, doar citire), cu symlink-ul `snappymail`. Arhiva e instalată doar dacă semnătura ei GPG e făcută cu cheia proiectului, păstrată în `install/webmail/snappymail-releases.asc`. O versiune nouă trebuie să pornească cu PHP-ul serverului înainte să o înlocuiască pe cea veche, iar installerul nu trece singur la una mai veche.
- PHP-ul rulează ca utilizatorul `hpwebmail`, nu ca `hpsites`, cu `open_basedir` și fără `exec` și funcțiile similare. Panelul scrie un extprocessor LSAPI la nivel de server (`hpanel_webmail_php`, cu `extUser`/`extGroup hpwebmail`), folosit de vhost-ul `webmail`. Din web se ajunge doar la pagina de intrare și la fișierele statice.
- Datele sunt în `/var/lib/hpwebmail/data`. Configurația și domeniile sunt ale lui root, iar PHP doar le citește; pagina de administrare, actualizarea din interfață, plugin-urile și GnuPG pe server sunt oprite (prin ele au trecut cele mai grave probleme de securitate din 2026). Imaginile externe le încarcă browserul, după acordul cititorului: serverul nu descarcă adrese alese de expeditor.
- Agendele sunt în MariaDB: baza și utilizatorul `hpwebmail`, doar pe socket-ul local. Numele bazelor site-urilor au mereu `_`, deci nu se pot suprapune. Cheia și parola rămân în `/etc/hpanel/webmail.key` și `webmail-db.pass` (root 0600) între actualizări. Numele, semnăturile și setările sunt fișiere, pe căsuță, în `storage/`.
- SnappyMail vorbește cu Dovecot pe `ssl://127.0.0.1:993` și cu Exim pe `ssl://127.0.0.1:465`, cu adresa și parola căsuței. Expeditorul trebuie să fie căsuța autentificată, ca la orice client. Se poate intra doar cu căsuțe de pe acest server.
- O parolă greșită primește codul 203 în loc de 200 (`install/webmail/include.php`), ca Protecția să poată număra încercările din jurnalul web.
- **„Deschide”** din lista de căsuțe intră în webmail fără parola căsuței, pe care panelul nu o știe (are doar hash-ul). Panelul face o parolă temporară (`internal/sites/webmail.go`) și îi scrie hash-ul în `/var/lib/hpanel-mail/webmail`, al doilea `passdb` din Dovecot, valabil doar de pe 127.0.0.1 (`allow_nets`), deci doar prin webmail. Parola căsuței și programele de e-mail nu sunt afectate. Parola temporară ține 8 ore de la ultima deschidere și se termină mai devreme când căsuța e ștearsă, primește altă parolă sau panelul repornește. Ajunge la webmail în corpul unui POST spre `hpanel-open.php` (`install/webmail/open.php`), deci nu apare în jurnale. Pagina aceea nu redirecționează cu 30x: venind de la adresa panelului, browserul nu ar trimite cookie-urile `SameSite=Strict`. Conturile suplimentare ale căsuței nu se văd în această sesiune (`hpanel-open.ini`): parolele lor sunt criptate cu parola căsuței și pot fi ale altui site. Pe aceeași adresă de webmail e deschisă o singură căsuță odată.
- **Trecerea de la Roundcube** se face singură la actualizare: contactele, grupurile (ca și categorii), numele și semnăturile sunt copiate o singură dată (`migrate-roundcube.php`). Mesajele sunt în Dovecot, deci nu se schimbă. Nu se copiază preferințele de afișare și adresele adunate automat. Tabelele Roundcube rămân în bază, iar codul lui e șters la următoarea rulare a installerului.
- Adrese: `webmail.<hostname panel>` (certificat propriu, emis împreună cu cel al panelului, dar separat, ca un DNS lipsă să nu blocheze certificatul panelului) și `webmail.<domeniu>` pentru site-urile cu alias de panel (intră în certificatul și în DNS-ul site-ului, ca `panel.<domeniu>`).

## Notificări

Panelul verifică serverul la fiecare minut (`internal/monitor`) și trimite doar schimbările de stare, la e-mailul administratorului și, dacă e configurat în Setări → Notificări, pe Telegram (token de bot + chat id, opțional un topic din grup):

- un serviciu activat (OLS, MariaDB, Exim, Dovecot, rspamd, Redis/Valkey, Docker rootless, cron, unitățile hpanel) nu mai rulează 2 minute la rând, apoi când repornește. Starea se citește cu `systemctl show`, fără privilegii;
- disc peste 90% (revenire sub 85%), memorie peste 95% timp de 3 minute, load peste 2× numărul de CPU timp de 5 minute;
- IP blocat permanent, backup eșuat, actualizare reușită sau eșuată;
- raport zilnic la ora 9 (se poate opri): resurse, servicii, site-uri care nu merg, atacuri și backup-uri din ultimele 24 de ore, adrese blocate, vulnerabilități, malware și carantină (`internal/sites/daily.go`). Se trimite o dată pe zi, și dacă panelul repornește în acea oră.

Tokenul Telegram stă în baza panelului și nu e afișat întreg. „Salvează și trimite test” salvează doar dacă mesajul de test a ajuns. Topicul se dă ca ID sau ca link (`https://t.me/c/<grup>/<topic>`, din care se ia și chat id-ul) și se trimite ca `message_thread_id`. Dacă topicul e șters sau închis între timp, notificarea ajunge în grup, ca să nu se piardă.

### Canalele fiecărui utilizator

În Contul meu → Notificări fiecare utilizator își conectează propriile canale: Telegram (bot, chat, topic), e-mail, Slack și Discord (webhook). Codul e în `internal/notify/channels.go` (trimitere), `personal.go` (cine ce primește) și `internal/web/channels.go`.

- **Conectarea cere testul:** panelul trimite un cod de 6 cifre la destinația nouă, iar canalul e folosit doar după ce codul e scris în panel (10 minute, 5 încercări, cel mult 15 teste pe oră). Așa se vede și o adresă greșită pe care serviciul o acceptă. La schimbare, destinația veche rămâne activă până la confirmare.
- **Administratorii** primesc evenimentele serverului pe canalele lor, pe lângă adresa de la instalare și Telegram-ul din Setări; aceeași destinație primește un singur mesaj. Pentru un administrator fără altă adresă, canalul E-mail e chiar adresa de la instalare și se oprește de acolo.
- **Clienții** primesc alertele site-urilor lor (atacuri, vulnerabilități). Fără nicio alegere, ele vin la adresa de e-mail a contului, ca înainte.
- **Oprit înseamnă oprit:** pe un canal oprit nu se trimite nimic, nici când celelalte eșuează. Un client care nu a oprit e-mailul primește mesajul la adresa contului dacă toate canalele lui eșuează. Ultima eroare a unui canal se vede în pagină.
- **Securitate:** panelul trimite doar la `hooks.slack.com`, `hooks.slack-gov.com` și `discord.com`, cu adresa verificată și fără redirecționări, deci un utilizator nu îl poate folosi ca să ajungă la servicii interne. Tokenurile și webhook-urile stau în baza panelului, nu apar în pagină, în erori sau în jurnal. Mențiunile (`@everyone`, `<!channel>`) sunt dezactivate.

## Login prin link pe e-mail

Fiecare utilizator poate avea un e-mail (panel → Utilizatori). Pe pagina de login, „Intră cu link pe e-mail” trimite un link valabil 15 minute, de unică folosință (salvat doar ca hash). Linkul deschide o pagină cu un buton, ca scannerele de e-mail care deschid linkuri să nu îl consume. 2FA se cere în continuare.

- Un client cu e-mail intră doar prin link. Un administrator poate folosi și parola.
- Răspunsul e identic pentru adrese necunoscute. Limite: 3 linkuri la 15 minute per utilizator, 10 pe oră per IP, plus protecția la ghicire de mai jos.
- Linkul folosește gazda cererii doar dacă e panelul sau un alias `panel.`/`admin.` al unui site; altfel hostname-ul panelului, ca un `Host` falsificat să nu poată fura linkul.
- E-mailul pleacă prin Exim local (127.0.0.1:25).

## IP-uri confirmate

Parola sau o sesiune furată nu ajung: de pe o adresă IP neconfirmată, un utilizator autentificat vede doar pagina de confirmare (`internal/web/access.go`). Fișierele, terminalul, phpMyAdmin/pgAdmin și restul panelului rămân închise. Lista paginilor permise e scurtă (`access.allows`), deci o pagină adăugată mai târziu e închisă din start; `TestIPGateMatrix` încearcă toate rutele.

- **Prima adresă** de pe care se conectează un utilizator e confirmată singură, o dată. La actualizarea unui panel folosit deja, contează ultima adresă din jurnalul de acțiuni (90 de zile).
- **Celelalte adrese** se confirmă cu un cod de 8 cifre sau un link trimise pe e-mail (10 minute, o singură folosire, 5 încercări, salvate doar ca hash) ori cu un cod din aplicația 2FA. Codul și linkul merg doar în sesiunea și de pe adresa care le-au cerut: proprietarul care apasă din greșeală linkul cerut de un străin nu îi deschide accesul. Adresa de e-mail din pagină și IP-ul din mesaj sunt mascate. La login-ul prin link, bifa „Ține minte această adresă IP” confirmă adresa direct.
- **Firewall:** SSH (administratori) și SFTP (toți) se deschid pentru adresele confirmate, pe lângă regulile din Firewall. Pentru IPv6 se confirmă rețeaua /64. Ștergerea unei adrese închide porturile pentru conexiuni noi; conexiunile SSH/SFTP deja deschise rămân până se încheie. Un terminal web se închide în cel mult 20 de secunde.
- **Acces pentru altcineva** (altă adresă, regulă de firewall, SFTP temporar pentru alt IP): se cere din nou un cod, valabil apoi 10 minute.
- **Doar vizualizare, 30 de minute:** fără confirmare se poate deschide `/view`, cu starea domeniilor și resursele serverului. Nu arată vulnerabilități, loguri, utilizatori sau adrese și nu poate schimba nimic. E legat de sesiune și de IP, de cel mult 3 ori în 24 de ore per utilizator, iar titularul primește un e-mail.
- **Fără blocare proprie:** confirmarea se cere doar conturilor care au cum să confirme, adică au 2FA sau un e-mail verificat (cu un cod sau un login prin link). Un administrator fără ele o pornește din panel → IP-uri confirmate. Dacă nu mai merge nici e-mailul, nici aplicația, pe server: `sudo -u hpanel /opt/hpanel/bin/hpanel confirm-ip <utilizator> <ip>`, sau `confirm-ip off` pentru tot serverul.
- O adresă neconfirmată nu ajunge pe lista albă a protecției, chiar dacă parola de administrator e corectă.
- Cu `--firewall none`, SSH și SFTP nu sunt filtrate; confirmarea protejează doar panelul.

## Protecție la ghicirea parolelor

Login-ul în panel (parolă și cod 2FA) și SFTP numără încercările greșite per IP în baza panelului, deci un restart nu le resetează (`internal/guard`):

- 3 greșeli în 10 minute: IP-ul e blocat 10 minute.
- 10 greșeli într-o oră (se numără și încercările făcute cât login-ul e blocat): IP-ul intră în firewall, pe treptele din [Protecție](#protecție-atacuri-și-scanări): 30 min, 4 ore, 24 de ore, permanent. Fără firewall gestionat de panel (`--firewall none`) e refuzat permanent doar la login.
- Un login reușit șterge numărătoarea. IP-urile de pe lista albă, cele din regulile firewall cu sursă (adresele administratorilor) și loopback pot fi blocate doar 10 minute, niciodată permanent.
- Deblocare: panel → Protecție → Blocate, sau `sudo -u hpanel hpanel unban <ip>` (fără IP afișează lista).

## Protecție: atacuri și scanări

Panel → Protecție (`internal/shield`). Vede atacurile pe site-uri, panel, e-mail, SSH și SFTP și blochează IP-ul în nftables. Nu folosește CrowdSec sau fail2ban: motorul e în binarul panelului.

Are două jumătăți:

- **Panelul (fără root)** citește jurnalele, numără abaterile per IP, decide blocările și le scrie în `/var/lib/hpanel/run/shield.json` (listele publice în `shield-lists.txt`).
- **`hpanel-shield.service` (root, doar `CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_CHOWN`)** verifică fișierele de 3 ori pe secundă, validează din nou fiecare adresă și actualizează tabelul propriu `inet hpanel_shield` (prioritate -10, înaintea celorlalte tabele). Nu ascultă pe niciun port și nu primește comenzi. Dacă se oprește, tabelul rămâne încărcat; dacă tabelul dispare (`nft flush ruleset`), îl încarcă la loc.

| Ce vede | De unde |
|---|---|
| Scanări de porturi (nmap, masscan), pachete TCP malformate, flood de conexiuni pe 80/443 | direct în kernel, seturi dinamice nftables |
| SQL injection, path traversal, execuție de cod, căutare de `.env`/`.git`/copii de bază de date, scanare de site (404), unelte de atac, flood de cereri, parole pe WordPress și webmail | jurnalul comun OLS `/var/log/hpanel-web/access.log`, scris de workeri și citit doar de panel |
| SQL injection, XSS și alte atacuri trimise prin formulare, JSON sau cookie-uri | filtrul web (mai jos) |
| Parole ghicite pe SMTP, relay, adrese inexistente | jurnalul Exim (ACL pentru `hpanel`) |
| Parole ghicite pe SSH, IMAP și POP3 | `journalctl -f`, doar mesajele unităților sshd și dovecot (`_SYSTEMD_UNIT`, pe care un alt proces nu îl poate falsifica) |
| Parole ghicite în panel și SFTP | `internal/guard` |

- **Trepte:** 30 min, 4 ore, 24 de ore, apoi permanent. Permanent devine și un IP care trimite 30 de pachete cât e blocat pe treapta a treia (primele 10 minute nu se numără). După 30 de zile fără atacuri IP-ul e uitat. Toate valorile se schimbă din tab-ul „Reguli”.
- **Lista albă** nu e blocată niciodată, nici de listele publice: loopback, adresele serverului, ce adaugă administratorul, sursele regulilor permanente din Firewall, rețelele Cloudflare și, automat pentru 7 zile, IP-ul de pe care un administrator folosește panelul. IPv6 se blochează pe /64.
- **Cloudflare:** firewall-ul vede doar IP-urile Cloudflare, deci atacatorul din spatele lor e refuzat (403) de OpenLiteSpeed prin `accessControl`. OLS ia IP-ul din `CF-Connecting-IP` doar când conexiunea vine din rețelele Cloudflare, așa că un header falsificat nu poate bloca pe altcineva. Schimbările produc cel mult un reload OLS la 30 de secunde (deblocarea manuală se aplică imediat); încap cele mai noi 500 de adrese.
- **Liste publice**, descărcate direct de la sursă de 1–4 ori pe zi: [Spamhaus DROP](https://www.spamhaus.org/drop/), [CINS Army](https://cinsscore.com/), [Emerging Threats](https://rules.emergingthreats.net/) (pornite), [blocklist.de](https://www.blocklist.de/), [FireHOL Level 1](https://iplists.firehol.org/), ieșirile Tor (oprite) și până la 5 liste proprii. O descărcare eșuată păstrează lista veche. Adresele private și rețelele prea mari sunt ignorate.
- **Scurgeri de date:** site-urile refuză `.env`, `.git`, `.sql`, `.bak` și altele asemănătoare. Dacă totuși un astfel de fișier răspunde cu 200, panelul îl verifică și anunță administratorul.
- **Motoare de căutare:** Googlebot, Bingbot și altele, confirmate prin DNS invers și direct, nu sunt blocate pentru 404-uri. Un User-Agent fals nu ajută.
- **Deblocare:** pe rând sau toate odată din panel. Din consolă: `sudo -u hpanel /opt/hpanel/bin/hpanel unban <ip>|all` și `hpanel allow <ip|cidr>`.
- Limită: cu `--shared-sites-user` PHP-ul site-urilor rulează ca utilizatorul workerilor OLS, deci un site compromis ar putea scrie în jurnalul comun. Cu utilizatori per site (implicit) nu poate.
- Limită: un atac volumetric (DDoS) care umple banda serverului nu poate fi oprit pe server. Pentru acela trebuie proxy Cloudflare sau protecția furnizorului.

### Alertele de atac asupra unui site

Panel → Atacuri (`internal/shield/attacks.go`), vizibil și pentru proprietar, doar cu site-urile lui. Un atac începe când o adresă trece de limita unei reguli pe acel site. Panelul ține minte ce s-a încercat, de pe ce adrese, câte au fost blocate și când s-a oprit.

- **Mic:** una sau câteva adrese. E zgomotul obișnuit al Internetului: se blochează singur și apare doar în pagină.
- **Mare**, dacă în 10 minute cel puțin 5 adrese trec de limite, sau se adună 100 de cereri ostile (și de la adrese care rămân fiecare sub limită, de exemplu parole ghicite de pe multe IP-uri), sau traficul de la toți vizitatorii trece două minute la rând de prag (implicit 3000 de cereri pe minut) și de 10 ori peste cel obișnuit. Un vârf de 5 ori peste prag e anunțat imediat. În primele 10 minute după pornire, cât nu se știe traficul obișnuit, pragul e de 5 ori mai mare, iar un minut nu contează la învățare cu mai mult decât pragul, ca un flood început imediat după o repornire să nu treacă drept trafic obișnuit. Minutele fără trafic de după pornire contează ca trafic învățat, ca un val pe un site liniștit să fie văzut.
- La un atac mare, administratorul (e-mail, Telegram) și proprietarii cu adresă de e-mail primesc un mesaj în câteva secunde și încă unul la oprire. În panel apare o bandă roșie pe toate paginile. Adminul poate alege să fie anunțat orice atac sau niciunul.
- Administratorul primește cel mult un mesaj pe minut despre atacuri, cu toate noutățile. Mesajele nu conțin text ales de atacator; exemplele de cereri sunt doar în panel.
- Un atac mare s-a oprit după 30 de minute de liniște, unul mic după 15. Starea e în SQLite, deci o repornire nu repetă mesajele. Istoricul se păstrează 90 de zile.
- 404-urile obișnuite și adresele de pe lista albă nu contează ca atac; traficul adreselor de pe lista albă intră totuși în pragul de trafic.
- **Limite:** floodul de conexiuni oprit în kernel nu se știe pentru ce site era, deci apare doar în Protecție. O creștere reală și bruscă de vizitatori poate semăna cu un DDoS.

## Filtru web (ModSecurity și OWASP CRS)

Panel → Protecție → Filtru web (alegerea serverului) și site → Filtru web (alegerea site-ului, și pentru clienți). Codul e în `internal/waf` și `internal/sites/waf.go`.

Protecția de mai sus vede doar jurnalul web: adresa cererii, după ce site-ul a răspuns. Filtrul citește cererea întreagă (adresa, formularele, JSON, XML, cookie-urile, antetele, numele fișierelor încărcate) **înainte** să ajungă la site și răspunde cu 403 la un atac: SQL injection, XSS, execuție de comenzi, Log4Shell, path traversal, includere de cod, cod PHP injectat, SSRF, session fixation, cereri HTTP trucate, unelte de scanare.

- **Cum:** modulul ModSecurity al OpenLiteSpeed (pachetul `ols-modsecurity`, aceeași versiune ca serverul) cu regulile [OWASP CRS](https://coreruleset.org/) 4.25 LTS, incluse în binarul panelului (`internal/waf/crs`). Regulile dau puncte, iar la 5 puncte cererea e oprită. Se folosește nivelul de strictețe 1, gândit să nu oprească vizitatori obișnuiți.
- **Moduri:** blochează (implicit, pe toate site-urile), doar înregistrează, oprit. Setarea serverului e `waf`; coloana `sites.waf` e goală cât timp site-ul o urmează.
- **O cerere oprită din greșeală** apare în pagina site-ului cu butonul „Permite”: regulile care au oprit-o nu se mai aplică pe acea pagină a acelui site (`sites.waf_skip`). Celelalte reguli rămân.
- **Cookie-urile reclamelor Google** (`FCCDCF`, `FCNEC`, `FCOEC`, `__gads`, `__gpi`, `__eoi`, puse de AdSense și de mesajul lui de consimțământ) nu sunt căutate, pe niciun site: conțin JSON în JSON, pe care regula 942550 îl lua drept SQL injection, iar cine accepta reclamele primea 403 de la a doua pagină. Aplicațiile nu le citesc. Orice alt cookie e verificat.
- **WordPress** are excepțiile lui oficiale (editor, comentarii, personalizare, pluginuri), numai pe site-urile PHP, Docker și reverse proxy. Pentru Laravel, Node.js, Python, Rust și site-uri statice sunt scoase, pentru că acolo ar fi doar găuri.
- **Regulile** se încarcă o singură dată pe server (`<conf>/waf/main.conf`), iar fiecare site are un fișier mic cu modul și excepțiile lui. Măsurat: 200 de site-uri adaugă aproximativ 28 MB pe worker; o cerere obișnuită ține cu 3–5 ms mai mult (paginile fără filtru: 0,4 ms).
- **Jurnalul** `waf.log` e scris de OLS, citit de panel și golit la 1 MB sau după un minut de liniște. Panelul păstrează 30 de zile numărătorile și cel mult 500 de cereri pe site: regula, pagina și numele câmpului, **niciodată valoarea trimisă**, care poate fi o parolă.
- **IP-ul:** 8 cereri oprite în 10 minute (regula „Cereri oprite de filtrul web”) blochează IP-ul după treptele din Protecție. Cererile contează și la alertele de atac.
- **`hpanel_body`**, un modul mic al panelului (`internal/waf/body`, sursa și cele două binare făcute cu `build.sh`; îl pune `hpanel ols-prepare`). Fără el, OpenLiteSpeed pornește PHP înainte ca ModSecurity să termine de citit un formular care vine în mai multe pachete: vizitatorul primește 403, dar atacul a ajuns deja la site. Filtrul pornește numai dacă există ambele module.
- **Limite de mărime:** formularele, JSON și XML peste 1 MB sau cu peste 3000 de câmpuri sunt oprite fără să fie căutate, altfel umplutura ar ascunde un atac sau ar ține ocupat serverul. Încărcările de fișiere nu sunt limitate.
- **Actualizare:** regulile noi vin cu panelul (vezi `internal/waf/crs/README.md`), modulul odată cu OpenLiteSpeed. La revenirea la un OpenLiteSpeed mai vechi, modulul e scos și pus la loc în versiunea potrivită.
- După orice schimbare a regulilor se rulează `deploy/dev/waf-test.sh` pe un server real: un fișier de reguli greșit oprește filtrul fără altă urmă decât o eroare în `error.log`.

Limite:

- conținutul fișierelor încărcate nu e verificat (îl caută antivirusul), iar câmpurile unei încărcări mai mari de 13 MB nu sunt verificate;
- WebSocket nu e verificat;
- textul comentariilor WordPress e lăsat în seama WordPress, care curăță singur codul din ele;
- o cerere cu aproape 3000 de câmpuri ține ocupat un worker aproape o secundă;
- filtrul nu înlocuiește actualizările: oprește atacurile cunoscute, nu orice greșeală din codul unui site.

## Boți și inteligență artificială

Panel → Protecție → Boți și AI (alegerea serverului) și site → Boți și AI (alegerea site-ului, și pentru clienți). Codul e în `internal/bots`.

- Roboții sunt recunoscuți după User-Agent și primesc 403 de la OpenLiteSpeed, prin reguli de rewrite puse înaintea cache-ului de pagini, a redirecționării spre HTTPS și a aplicației. Regula e aceeași pentru toate tipurile de site și pentru domeniile lor suplimentare.
- Grupuri: boți răi și crawlere AI (refuzate implicit), căutare și asistenți AI, boți SEO (permise implicit: primii aduc vizitatori, ceilalți pot fi folosiți chiar de proprietar).
- Alegerea serverului e în setarea `bots`; coloana `sites.bots` e goală cât timp site-ul o urmează, `-` înseamnă că nu refuză pe nimeni.
- Nu sunt refuzate niciodată: motoarele de căutare, previzualizările de linkuri (Facebook, WhatsApp, Telegram), clienții HTTP generali (`curl`, biblioteci: îi folosesc aplicațiile și plățile), `robots.txt`, fișierele de verificare ACME și cererile unui WordPress către el însuși (`WordPress/…`, numele conține adresa site-ului).
- Google-Extended și Applebot-Extended există doar în `robots.txt`: Google și Apple citesc paginile pentru AI cu roboții de căutare. Panelul arată rândurile de adăugat, fișierul rămâne al site-ului.
- Protecția numără din jurnalul web roboții recunoscuți, pe zi și pe site (`bot_hits`, 30 de zile). Un robot refuzat după nume nu e socotit scanare, ca IP-ul lui să nu fie blocat pe site-urile care îl vor. Adresele inexistente (404) se numără în continuare. Regula „Crawlere AI” din Protecție, oprită implicit, blochează IP-ul pe tot serverul.
- Fără firewall gestionat de panel (`--firewall none`) nu există pagina Protecție: se aplică alegerea implicită, fiecare site o poate schimba, iar roboții nu sunt numărați.
- Limită: un robot care se dă drept browser nu e recunoscut după nume. Îl opresc regulile de scanare și de prea multe cereri din Protecție.

## Actualizările de securitate ale sistemului

Panel → Setări → Sistem (`internal/osupdate`). Sunt pornite implicit, noaptea la ora 04:00; ora se alege din panel. Panelul nu instalează nimic: scrie doar setările și o cerere în `run/`, iar root le validează din nou.

- **`hpanel-os-update.service` (root, oneshot)** e pornit de un timer orar și de `hpanel-os-update.path` (butonul „Instalează acum”). Fără cerere, lucrează doar la ora aleasă sau dacă au trecut peste 48 de ore de la ultima rulare. Folosește același lock ca instalatorul și `update.sh`.
- **Ce instalează:** pe Ubuntu/Debian doar sursele de securitate, prin `unattended-upgrades` (`/etc/apt/apt.conf.d/99hpanel-os-update`; rularea proprie a distribuției e oprită); pe Rocky/Alma/RHEL `dnf upgrade --security`. Repo-urile fără date de securitate (OpenLiteSpeed, `lsphp`, rspamd, Docker) se aduc la ultima versiune.
- **După instalare** repornește serviciile care încă rulează cod înlocuit pe disc (citit din `/proc/*/maps`), mai puțin cele care nu se repornesc pe un server în funcțiune (dbus, `systemd-*`, NetworkManager). Un serviciu care rula și s-a oprit e repornit.
- **Revenire:** dacă `lsws` nu pornește sau panelul nu mai răspunde pe 443 după o versiune nouă de OpenLiteSpeed, se revine la cea veche și actualizarea ei se reia doar la cerere. Repo-ul apt are doar ultima versiune, așa că pachetul în uz e păstrat în `/var/cache/hpanel`; pe Rocky ajunge `dnf downgrade`.
- **Repornirea serverului** (kernel, glibc) e semnalată în panel și prin notificări. Se face din buton sau, dacă opțiunea e bifată (implicit nu), automat după rularea de noapte.
- Starea și ultimele 15 rulări: `/var/lib/hpanel-state/os-update.json`. Jurnalul complet: `/var/log/hpanel-os-update.log`.

## Firewall

Totul e închis implicit (tabel nftables propriu `inet hpanel`, politică `drop` pe input). Tabelul nu atinge `/etc/nftables.conf` și nici tabelele Docker.

- Deschise pentru oricine: 80 și 443/tcp, 443/udp (HTTP/3), porturile de e-mail (25, 465, 587, 993, 995; lipsesc cu `--no-mail`) și `--open-ports`. Lista o scrie installerul în `/etc/hpanel/firewall.json` (root:hpanel 0640), împreună cu backend-ul, portul SSH și portul SFTP.
- SSH, SFTP și orice alt port se deschid doar pentru IP-urile/rețelele adăugate în panel → Firewall (doar administratori). O regulă cu acces pentru oricine trebuie bifată explicit. Panelul (443) rămâne mereu accesibil, ca să poți adăuga IP-uri.
- Panelul nu are root. Scrie regulile în `/var/lib/hpanel/run/firewall-rules.json` și atinge `firewall-apply`. Atunci `hpanel-firewall-apply.path` pornește `hpanel firewall-apply` ca root. Comanda citește fișierul fără să urmeze symlink-uri, validează din nou fiecare câmp (port, tcp/udp, IP sau CIDR cu `net/netip`; nota nu ajunge în nft) și verifică regulile cu `nft -c`. Abia apoi le încarcă atomic. La o eroare rămân regulile vechi. Rezultatul ajunge în `/var/lib/hpanel-state/firewall-status`, un director al lui root pe care panelul doar îl citește.
- La boot, `hpanel-firewall.service` aplică regulile. Dacă aplicarea eșuează, încarcă ultimul set bun (`/etc/hpanel/hpanel.nft`).
- La prima instalare, IP-urile de pe care administratorul e conectat (sesiunea SSH, conexiunile SSH deschise, ultimele login-uri) primesc acces la SSH și SFTP, ca să nu fie blocat (`hpanel firewall-seed`, o singură dată).
- Cu firewalld activ (Rocky), pachetele trec prin ambele tabele. Installerul deschide porturile și în firewalld, iar filtrarea pe IP o face tabelul `inet hpanel`.

## Rețea și 443

```
Internet ──:80/:443──► OpenLiteSpeed (master root, workeri hpsites)
                         ├── example.ro / www.example.ro ─► vhost site (LSAPI → lsphp, ca hpsites)
                         ├── panel.example.ro / admin.example.ro ─► vhost panel_<slug> (cert-ul site-ului) ─┐
                         └── panel.host.ro (hostname principal) ─► vhost hpanel ────────────────────────────┤
                                                                                                             ▼
                                                                                  hpanel pe 127.0.0.1:8090 (utilizator hpanel)
```

- Panelul ascultă doar pe loopback; din exterior se ajunge la el numai prin OLS pe 443.
- Fiecare site cu „panel alias” primește un vhost propriu care trimite spre panel, ca SNI să servească certificatul site-ului pentru `panel.<domeniu>`.
- Un site fără SSL e mapat doar pe :80. După emiterea certificatului e mapat și pe :443, iar :80 redirecționează spre HTTPS (în afară de `/.well-known/acme-challenge/`).
- Firewall: public doar 80, 443 și porturile de e-mail. SSH, SFTP și restul se deschid doar pentru IP-urile permise din panel. Consola WebAdmin OLS (7080) rămâne închisă.

## SSL

- acme.sh e instalat în `/var/lib/hpanel/acme` și rulează ca `hpanel`.
- Provocarea HTTP-01 e servită din `/srv/hpanel/acme/.well-known/acme-challenge/`, mapat pe **toate** vhost-urile, deci funcționează și pentru `panel.<domeniu>`.
- Un domeniu și subdomeniile lui folosesc **un singur certificat**, al domeniului (`internal/sites/certs.go`):
  - Când DNS-ul domeniului e în contul Cloudflare al panelului, certificatul e **wildcard**: `domeniu` + `*.domeniu`, prin DNS-01. Subdomeniile noi au HTTPS imediat. `*.` acoperă un singur nivel, deci `a.b.domeniu` e trecut separat.
  - Altfel, sau dacă wildcard-ul nu reușește, certificatul listează `domeniu`, `www`, aliasurile panelului și toate subdomeniile din panel (HTTP-01). Un subdomeniu nou e adăugat și certificatul se emite din nou, la câteva zeci de secunde după creare.
  - Un certificat wildcard bun nu e înlocuit cu unul mai slab doar pentru că reînnoirea a eșuat o dată; se trece la varianta cu listă abia când expirarea e aproape. Dacă un subdomeniu nu poate fi validat, domeniul primește totuși certificat fără el.
  - Un subdomeniu primește certificat propriu doar când al domeniului nu-l poate acoperi (de exemplu domeniul e găzduit în altă parte). Când domeniul îl acoperă, certificatul propriu e șters.
  - Un site separat pe un subdomeniu (`app.domeniu`) folosește și el certificatul domeniului, până are unul al lui.
- Certificatele emise înainte pentru domeniile din Cloudflare devin wildcard la prima verificare orară (dacă emiterea automată e pornită).
- Autoritatea se alege în Setări → SSL. Dacă prima refuză (limite, întreruperi), se încearcă a doua. ZeroSSL deschide contul singur, cu adresa de e-mail de acolo.
- La HTTP-01, un nume fără DNS spre server ar bloca tot certificatul, așa că `www`, `panel` etc. care nu duc aici sunt lăsate deoparte și adăugate automat când DNS-ul lor e corect.
- La fiecare oră panelul (`Manager.CheckSSL`) emite certificatele lipsă pentru domeniile al căror DNS duce direct la IP-ul public al serverului. Domeniile legate de Cloudflare se emit mereu, prin DNS-01, și cu norul portocaliu: panelul trece modul SSL pe „Full” dacă tokenul are voie, iar OLS nu redirecționează cererile venite cu `X-Forwarded-Proto: https`, deci nici modul „Flexible” nu face buclă. Cele din spatele altui proxy nu se emit automat. Crearea unui site și legarea de Cloudflare pornesc verificarea după 20 de secunde. Eșecurile se reiau după 1, 2, 4… până la 24 de ore (autoritățile limitează validările eșuate).
- Tot atunci reînnoiește certificatele cărora le-a rămas mai puțin de o treime din durată (cron-ul acme.sh nu a reușit) și anunță administratorul dacă nu merge. Pragul e o fracțiune, nu un număr de zile: Let's Encrypt trece de la 90 la 64 de zile (februarie 2027), apoi la 45 (2028).
- Reînnoirea: cron-ul lui `hpanel` (pus de acme.sh). După reînnoire acme.sh rulează `hpanel reload`, care declanșează unitatea de reload.

## Baze de date

Instalatorul creează contul MariaDB `hpanel@localhost` cu privilegiile la nivel de bază de date pe toate bazele (`WITH GRANT OPTION`, ca să dea fiecărui site utilizatorul lui), `CREATE USER` și `SET USER` (importul dump-urilor cu `DEFINER`). Sunt revocate `FILE`, `SUPER`, `SHUTDOWN`, `PROCESS`, `RELOAD` și privilegiile administrative fine din MariaDB 10.5+: panelul nu poate citi sau scrie fișiere prin MariaDB, nu poate opri serverul și nu poate schimba setări globale. Bazele unui site se numesc `<slug>_<nume>`, cu un utilizator cu același nume și parolă generată, afișată o singură dată și nesalvată.

## PostgreSQL

- Instalat implicit (`--no-postgres` îl sare), din pachetele distribuției: `postgresql` pe Debian/Ubuntu, `postgresql-server` pe Rocky/Alma. Ascultă doar pe localhost; `pg_hba.conf` e rescris de installer (original în `pg_hba.conf.orig`): `postgres` doar prin peer, restul doar cu parolă SCRAM.
- Panelul se conectează ca rolul `hpanel` (LOGIN CREATEDB CREATEROLE, nu superuser; parola în `/etc/hpanel/.postgres`). Pentru fiecare bază creează un rol cu același nume, baza deținută de acel rol și `REVOKE ALL ... FROM PUBLIC`, deci un site nu se poate conecta la baza altuia. `CONNECT` pe `postgres` și `template1` e retras de la PUBLIC.
- În tabul „Baze de date” apare alegerea motorului (MariaDB / PostgreSQL) doar când PostgreSQL e instalat. Conexiune pentru aplicații: host `127.0.0.1`, port `5432`.
- Backup: `pg_dump --no-owner --no-privileges` în `databases/<nume>.pg.sql`; importul folosește contul `<baza>-panel`, care primește rolul bazei, deci obiectele rămân ale site-ului.
- Serviciul `postgresql` e în lista „Servicii” și se oprește automat când nu există nicio bază PostgreSQL (dacă oprirea automată e activă); pornește din nou la crearea primei baze.

## DNS local (BIND)

Pentru domeniile fără Cloudflare, sau împreună cu Cloudflare, cu aceleași înregistrări în ambele (vezi „Sincronizare DNS în ambele sensuri”).

- Instalat implicit (`--no-dns` îl sare): `bind9` pe Debian/Ubuntu, `bind` pe Rocky/Alma. Doar autoritar: fără recursivitate, fără transferuri de zonă (AXFR), fără actualizări dinamice, versiune ascunsă, rate limiting pe răspunsuri.
- `named` rulează doar cât există zone: pornește la prima zonă (controlul serviciilor) și se oprește automat când nu mai e niciuna (dacă oprirea automată e activă). Portul 53 (UDP+TCP) e deschis în firewall de panel doar cât există zone.
- Panelul (utilizator `hpanel`) scrie fișierele de zonă și `zones.json` în `/var/lib/hpanel/dns` și atinge `run/dns-reload`. Root (`hpanel-dns-apply.path` → `hpanel dns-apply`) citește fișierele fără să urmeze symlink-uri, verifică numele zonelor, rulează `named-checkzone` pe o copie în `/etc/bind/hpanel` (Debian, permis de AppArmor) sau `/var/named/hpanel` (RHEL, context SELinux `named_zone_t`), scrie `zones.conf`, rulează `named-checkconf` și reîncarcă `named`. O zonă greșită își păstrează versiunea anterioară; un `zones.conf` respins e restaurat. Rezultatul ajunge în `/var/lib/hpanel-state/dns.json` și apare în tabul DNS.
- Pe fiecare site, tabul „DNS”: administratorul pornește DNS-ul local; panelul ține singur A/AAAA pentru gazdele site-ului (inclusiv alias-uri), glue pentru serverele de nume din domeniu și, cu e-mail, MX, SPF, DKIM, DMARC. Utilizatorul poate adăuga A, AAAA, CNAME, MX, TXT, CAA, SRV (validate; CNAME nu poate sta lângă alte înregistrări). Serialul e de forma AAAALLZZnn și crește doar când zona se schimbă.
- Serverele de nume (Setări → Rețea) sunt implicit `ns1.`/`ns2.` din domeniul hostname-ului panelului; la registrar se creează ca „child nameservers” cu IP-ul public.
- Wildcard rămâne doar cu Cloudflare (certificatul wildcard cere DNS-01 prin Cloudflare).

## E-mail (etapa 4)

```
Internet ──:25──► Exim ── domeniu găzduit? ── alias ──► redirect (aici sau extern)
                    │                       └─ căsuță ──► LMTP ──► Dovecot ──► /var/vmail/<domeniu>/<nume>/Maildir
client ──:587/465─► Exim ── AUTH (socket Dovecot) ── expeditor = contul autentificat ──► DKIM ──► Internet
client ──:993/995─► Dovecot (IMAP/POP3, doar TLS)
panel, PHP ──127.0.0.1:25 / sendmail──► Exim ──► DKIM (după domeniul din From:) ──► Internet
```

- **Nimic nu rulează ca root din cauza panelului.** Panelul scrie doar fișiere în `/var/lib/hpanel-mail` (proprietar `hpanel`, grup `hpmail`, 0640): `domains`, `mailboxes`, `aliases`, `dkim_domains`, `passwd` (Dovecot, parole `$6$` SHA512-CRYPT) și cheile DKIM. Exim le citește la fiecare mesaj, Dovecot recitește `passwd` când se schimbă, deci nu e nevoie de reload. Doar un certificat TLS nou cere reload, printr-un fișier-trigger urmărit de `hpanel-mail-reload.path` (aceeași schemă ca la OLS).
- Căsuțele sunt virtuale: niciun cont Linux. Mesajele sunt ale utilizatorului `vmail`; directoarele sunt create de panel cu grupul `vmail` și mod 2770, iar Dovecot copiază aceste permisiuni, ca panelul să poată afișa spațiul folosit și să șteargă o căsuță.
- PHP (`hpsites`) și OLS nu pot citi nimic din `/var/lib/hpanel-mail` sau `/var/vmail`.
- Trimiterea pe 587/465 cere TLS și autentificare; adresa expeditorului trebuie să fie chiar contul autentificat. Fără relay deschis: pe 25 se acceptă doar mesaje pentru domeniile găzduite.
- **Programele de e-mail se conectează la `mail.<domeniu>`**, nu la hostname-ul panelului (care merge în continuare). Panelul face înregistrarea DNS (A/AAAA, niciodată prin proxy-ul Cloudflare), o adaugă și când zona din Cloudflare e accesibilă cu tokenul, dar site-ul nu e legat de ea (fără să schimbe o înregistrare existentă), cere numele în certificatul site-ului și copiază certificatul în `tls/<domeniu>.pem/.key`; `tls_names` leagă numele de fișiere. Exim îl alege la fiecare conexiune după SNI. Dovecot are nevoie de blocuri `local_name`, pe care le scrie root (`hpanel mail-names`, din `hpanel-mail-reload.service`) în `/etc/dovecot/hpanel-names.conf`, după ce verifică din nou numele și perechile cheie/certificat: panelul nu scrie configurație citită ca root. Orice alt nume primește certificatul hostname-ului. MX și SPF folosesc tot `mail.<domeniu>`. Ele trec pe hostname doar când `mail.<domeniu>` nu duce sigur la server: înregistrarea e lăsată la Cloudflare (alta existentă, schimbată sau ștearsă acolo) sau numele e al altui site. PTR și numele din HELO rămân pe hostname, pentru că serverul are un singur PTR.
- **E-mailurile panelului** (alerte, linkuri, coduri) pleacă de la `hpanel@<hostname>`, iar Gmail refuză un expeditor fără SPF și DKIM. Hostname-ul are deci propria cheie DKIM: apare în `dkim_domains`, dar nu în `domains`, ca Exim să nu-l trateze ca domeniu găzduit. SPF și DKIM pentru hostname se publică automat: prin sincronizarea Cloudflare și zona BIND a site-ului sub care cade numele, sau direct în zona pe care o vede tokenul, dacă niciun site nu e legat de ea (`ensureHostMail`, la verificarea certificatelor). O înregistrare făcută de altcineva nu se schimbă. Pentru alt furnizor DNS, valorile sunt în Setări → Notificări. Dacă un site cu e-mail are chiar acest nume, folosește înregistrările site-ului.
- `webmail.<domeniu>` există și fără alias de panel, dacă site-ul are e-mail; pagina și e-mailul cu date îl arată doar când certificatul îl acoperă, altfel arată `webmail.<hostname>`.
- **Căsuță care doar trimite**: e în `passwd` (se autentifică) și în `sendonly`, nu în `mailboxes`. Mesajele către ea sunt refuzate la RCPT; cele cu expeditor gol (bounce-uri, verificări de expeditor) sunt acceptate și aruncate, altfel unele servere ar crede că adresa nu există.
- **Redirecționarea unei căsuțe** e o linie în `aliases`, cu adresa ei printre destinații dacă păstrează copia (Exim nu redirecționează a doua oară aceeași adresă). **CC/BCC automat** (`copies_cc`, `copies_bcc`) se aplică la ce trimite căsuța autentificată: ruterul `hp_copies` livrează câte o copie, iar CC apare și în antet.
- **Datele de conectare** se pot trimite pe e-mail la creare sau la schimbarea parolei (cel mult 30 pe oră de la un site). Parola e doar în acel mesaj: nu ajunge în baza de date, jurnal, audit sau mesajele panelului.
- Configurațiile sunt în `install/mail/` (o variantă Dovecot pentru 2.3 și una pentru 2.4) și se aplică prin `install/mail/setup-mail.sh`, care le validează (`exim -bV`, `doveconf`) înainte să le activeze. Cu `--no-mail`, Exim rămâne doar SMTP local, ca în etapa 1.

## Confirmarea domeniului la motoarele de căutare

- În „Prezentare”, lângă DNS, se lipește cheia primită de la Google, Bing, Yandex, Baidu sau Naver (`internal/sites/sitekeys.go`, tabelul `site_keys`). Panelul recunoaște ce s-a lipit și o pune unde trebuie: înregistrare TXT/CNAME, etichetă `<meta>` în prima pagină sau fișier în rădăcina site-ului.
- DNS: prin aceeași cale ca înregistrările adăugate manual (Cloudflare sau DNS local); altfel panelul arată ce trebuie adăugat la furnizor. Clienții pot adăuga aici doar aceste chei, nu alte înregistrări.
- Etichetă: în WordPress, un must-use plugin (`mu-plugins/hpanel-verificare.php`), pe care tema și actualizările nu îl șterg; la un site static, direct după `<head>` în `index.html`. În alt cod PHP și în aplicații panelul nu scrie: se folosește DNS sau fișierul. Cheile intră în cod PHP și HTML, deci sunt acceptate doar litere, cifre și `_+/=.-`.
- „Verifică” o caută ca un motor de căutare (DNS, respectiv pagina cerută serverului web local) și o pune la loc dacă lipsește. Confirmarea propriu-zisă o face motorul de căutare.

## Docker din Git

- La un site Docker, în loc de imagine se poate da un repository HTTPS + branch (+ token). Codul vine prin deploy-ul Git în `app/`, apoi panelul detectează automat cum se construiește: `compose.yaml`, `compose.yml`, `docker-compose.yaml`, `docker-compose.yml` sau `Dockerfile`.
- Dockerfile: imaginea `hpapp-<slug>:git` se construiește prin API-ul daemonului rootless (contextul e `app/`, fără link-uri simbolice), portul vine din `EXPOSE` sau din formular, iar containerul rulează ca orice site Docker.
- Compose: `docker compose -p hpapp-<slug>` cu un fișier override generat de panel: doar serviciul web (ales automat: `web`/`app`/`frontend`/`nginx`, primul cu `ports`, sau cel indicat) se publică pe `127.0.0.1:<port site>`, celelalte nu publică nimic. Sunt refuzate `privileged`, `network_mode: host`, `pid`/`ipc` host, `cap_add`, `devices` și montările din afara aplicației.
- Domeniul e servit prin reverse proxy (OLS) către acel port, cu SSL, ca la orice aplicație. Deploy-urile Git (manual, webhook, verificare automată) refac build-ul.

## Docker pe domeniu (website, Docker sau amândouă)

- Secțiunea „Docker” a unui site PHP sau static: fiecare domeniu și subdomeniu alege **Website**, **Docker** sau **Website și Docker** pentru proiectul din folderul lui (`internal/sites/domaindocker.go`, tabelul `site_docker`, un rând per domeniu, `host_id` 0 = domeniul principal). Secțiunea apare doar când panelul găsește un fișier compose sau `Dockerfile` în folderul domeniului ori într-un folder direct din el (ex. `backend/`, completat singur în formular); un domeniu fără ele e direct website, fără întrebare. Panelul propune Docker, dar nu schimbă nimic fără alegerea administratorului. Construirea, pornirea, oprirea și logurile sunt și pentru client.
- **Docker**: tot domeniul trece prin proxy spre container. `.htaccess` nu se mai aplică, iar fișierele Docker și `.env` nu sunt servite.
- **Website și Docker**: website-ul răspunde pentru domeniu, containerul doar la o cale (ex. `/api/`), cu adresa întreagă și WebSocket. Folderul proiectului Docker, datele montate din el și fișierele compose/Dockerfile sunt refuzate pe website.
- Website-ul rămâne activ până când containerul pornește prima dată și rezistă câteva secunde. Dacă un build eșuează, rămâne în funcțiune ce era înainte; motivul apare în secțiune.
- Numele sunt `hpapp-<slug>-h<host_id>`, deci mai multe domenii ale unui site pot avea fiecare containerele lui. Revenirea la website scoate containerele și păstrează volumele; ștergerea domeniului sau a site-ului le șterge.
- Deploy-ul din Git în folderul domeniului construiește versiunea nouă și păstrează `.env` și folderele montate.
- **Reguli compose** (`internal/docker/safe.go`, valabile și la „Docker din Git”): `docker compose` rulează ca utilizatorul panelului, deci fișierul nu poate citi nimic din afara proiectului. Sunt refuzate `include`, `extends`, `provider`, `volumes_from`, resursele `external`, `driver_opts` și orice cale (build, `env_file`, secrete, montări) care iese din proiect, inclusiv prin link-uri simbolice. `container_name` e ignorat.
- Fișierele proiectului ajung în imagini și în montări cu drepturile obișnuite (0644, scripturile 0755): pe server sunt închise pentru alți utilizatori, iar un program din container care nu rulează ca root nu le-ar putea citi. Folderul site-ului rămâne închis.
- Folderele în care scrie containerul („Date păstrate”, montările compose fără `:ro`) trec la utilizatorul cu care rulează proiectul, cum face Docker la un volum nou (`internal/docker/own.go`): proprietarul vine din imagine sau din `USER`. Panelul nu poate da fișiere altui utilizator, deci pune folderul deoparte, Docker îl face din nou, iar fișierele sunt copiate în el înainte de pornire. La fel un folder al altui utilizator (root, după o copiere făcută direct pe server); dacă panelul nu îi poate citi fișierele, eroarea spune ce comandă trebuie rulată. Cele goale trec din prima; cele cu fișiere doar dacă proiectul se oprește cu „permission denied”. Deploy-ul din Git nu mai atinge un folder care e al containerului.
- **Limita de procesor** (`cpus`, `deploy.resources.limits.cpus`): Docker-ul fără root o poate impune doar dacă systemd îi dă controllerul `cpu` înainte să pornească. Instalatorul cere asta pentru sesiunea `hpapps` (`hpanel-cgroups.conf` la `user@UID.service` și `user-UID.slice`) și o repornește o dată când fișierele se schimbă. Unde limita tot nu merge (Docker răspunde `CpuCfsQuota: false`), containerul ar fi refuzat cu totul: panelul pornește proiectul fără ea și o spune în secțiunea Docker.
- Teste: `internal/web/domaindocker_test.go`, `internal/docker/compose_test.go`.

## Deploy din Git

- Fila „Git” a unui site: repository HTTPS, sursa (un branch sau cel mai nou tag de versiune `vX.Y.Z`, adică release-ul), token opțional pentru repository privat, directorul țintă (`public_html`, sau `app` la aplicații), numele de păstrat (ex. `.env uploads`) și verificarea automată (15 min, oră, zi).
- Release cu mai multe variante (`internal/gitsync/release.go`): „Ce se ia din release” alege o arhivă atașată (ex. `app-shared-v1.2.0.zip`) sau o serie de taguri (`docker-v1.2.0`, `v1.2.0-docker`). Se salvează numele fără versiune, deci alegerea rămâne valabilă la release-urile următoare. Se ia cel mai nou release care are varianta; versiunile stabile au prioritate față de rc/beta. Fără variantă se ia codul sursă al celui mai nou tag `vX.Y.Z`; dacă există doar serii cu nume și sunt mai multe, deploy-ul cere alegerea uneia. Arhivele vin prin API-ul GitHub sau Gitea/Forgejo (nu GitLab), max 2 GiB, iar un singur director exterior e sărit.
- Rulează ca utilizatorul panelului cu `git`: `ls-remote`, apoi `fetch --depth 1` într-o clonă privată (`/var/lib/hpanel/git`) și `git archive`. Tokenul ajunge doar în mediul procesului git, ca antet HTTP, nu în argumente, URL sau fișiere. Sunt permise doar URL-uri https.
- Deploy: fișierele curente se arhivează în `backup/git/` (ultimele 5), conținutul vechi e înlocuit (în afară de numele păstrate), apoi site-ul se repornește (PHP: procese noi, aplicații: container repornit). Link-urile simbolice din repository sunt ignorate.
- Webhook: `POST https://<panel>/hooks/git/<id>/<secret>` pornește un deploy; tokenul e generat de panel. Adresa și tokenul se văd în fila „Git” și înainte de salvarea repository-ului (tabelul `site_hook`), dar webhook-ul răspunde 404 până atunci. Verificarea automată face deploy doar când commit-ul s-a schimbat.

## Acces SFTP temporar

- Din pagina site-ului → SFTP → „Acces temporar”: 1 oră … 7 zile. Panelul generează utilizatorul (`tmp-…`) și parola (afișată o dată); contul vede doar directorul site-ului, ca orice cont SFTP.
- Opțional, portul SFTP se deschide în firewall doar pentru un IP (sau „IP-ul meu”) pe aceeași durată. O regulă temporară nu scutește IP-ul de banurile de login.
- La expirare contul nu se mai poate autentifica, sesiunile deschise se închid, iar la fiecare minut contul și regula se șterg și firewall-ul se aplică din nou.

## Controlul serviciilor

- Pagina „Servicii” (doar administratori) arată serviciile instalate dintr-o listă fixă (OpenLiteSpeed + PHP, MariaDB, PostgreSQL, BIND, Exim, Dovecot, Rspamd, Redis/Valkey, ClamAV, Docker rootless, cron) cu starea și memoria lor (`systemctl show`, fără privilegii).
- Pornire/oprire/repornire: panelul scrie o cerere JSON în `/var/lib/hpanel/run/services/`; `hpanel-services.path` (DirectoryNotEmpty) pornește ca root `hpanel service-apply`, care verifică din nou lista fixă, rulează `systemctl enable --now` / `disable --now` / `restart` și golește directorul. Rezultatele: `/var/lib/hpanel-state/services.json`. OpenLiteSpeed poate fi doar repornit. Un serviciu nefolosit de niciun site (Docker, e-mail, PostgreSQL, DNS) nu apare în alerte și în raportul zilnic dacă nu rulează; modul automat îl dezactivează și când a căzut. Docker dezactivat rămâne așa după actualizarea panelului.
- După o cădere (nu după o oprire făcută de administrator), Exim, Dovecot, MariaDB, PostgreSQL și Redis/Valkey repornesc singure în 10 secunde, oricât de des ar cădea: instalatorul adaugă `hpanel-restart.conf` la unitățile lor, care pe Debian/Ubuntu și Rocky nu o fac toate.
- Oprire automată (implicit activă): la 5 minute, Docker rootless rulează doar dacă există site-uri Node.js/Docker, iar Dovecot și Rspamd doar dacă un domeniu are e-mail. Crearea unei aplicații sau activarea e-mailului pornește serviciul și așteaptă să fie activ. Un serviciu oprit e și dezactivat, deci monitorizarea nu îl raportează ca picat.

## Site-uri CMS (WordPress)

- Tipul „CMS” din dialogul „Site nou” creează un site PHP cu WordPress gata instalat. Panelul (utilizatorul hpanel, fără root) descarcă `https://wordpress.org/latest.tar.gz` (verificat cu `.sha1`, păstrat 12 ore în `cms-cache/`; altă sursă prin `cms.wordpress_url` sau `HPANEL_WORDPRESS_URL`), îl despachetează prin `tmp/` în `public_html/<domeniu>/`, creează baza `<slug>_wp` și scrie `wp-config.php` (chei generate, `DISALLOW_FILE_EDIT`, `FS_METHOD direct`, actualizări minore automate, adresa urmează schema cererii).
- Instalarea se termină prin `wp-admin/install.php`, apelat prin serverul web local (127.0.0.1:443, apoi :80) cu Host-ul site-ului, după ce OLS își reîncarcă configurația. Parola administratorului WordPress e introdusă de utilizator și nu se salvează în panel.
- Rulează în fundal; starea (`se instalează`, `instalat`, eroarea) apare pe pagina site-ului și se trimite notificare.

### Gestionare din panel (site → Dezvoltare → WordPress)

Merge pentru WordPress din orice domeniu al unui site PHP (`internal/sites/wpmanage.go`, `internal/web/wordpress.go`); într-un domeniu gol se poate instala unul nou.

- **Ce se poate:** pluginuri și teme (căutare pe wordpress.org, arhivă .zip scanată de antivirus, activare, dezactivare, actualizare, actualizare automată, ștergere, mai multe odată), actualizarea WordPress și a traducerilor, utilizatori, setările generale, limba, conectare fără parolă, mentenanță, verificarea și reinstalarea fișierelor, curățenia bazei, căutare și înlocuire (întâi probă), cache, cron, depanare, chei noi.
- **Cum:** ce încarcă WordPress rulează cu WP-CLI ca utilizatorul Linux al site-ului, prin `hpanel-term` (`term.Run`), niciodată ca panel. `wp-cli.phar` e descărcat de panel săptămânal, verificat cu `.sha512`, și copiat în `tmp/` al site-ului doar cât durează comanda. Lista (pluginuri, utilizatori, setări) o scrie `internal/cms/helper.php` într-un fișier pe care panelul îl citește; se reface după fiecare operație și la deschiderea paginii, dacă e mai veche de 30 de minute. Parolele ajung la helper într-un fișier șters imediat, nu în linia de comandă.
- **Schimbări care strică site-ul:** înainte și după activare sau actualizare se cer prima pagină și `wp-login.php`. Dacă după schimbare răspund cu 5xx, pluginul e dezactivat, tema dinainte revine sau versiunea veche e pusă la loc dintr-o copie. Versiunea WordPress nu se dă înapoi singură: pentru ea e backup-ul. Un plugin care oprește WordPress cu totul nu oprește și pagina: lista se citește cu `--skip-plugins --skip-themes`.
- **Teme pe care WP-CLI nu le poate încărca:** WP-CLI încarcă WordPress dintr-o funcție, deci variabilele din fișierele temei nu mai sunt globale și unele teme se opresc (`array_merge(): Argument #2 must be of type array, null given`), deși site-ul merge. Atunci helper.php rulează prin `internal/cms/direct.php`, care încarcă WordPress ca o vizită, iar comenzile WP-CLI primesc `--skip-themes`; nu apare nicio avertizare. Dacă nici așa nu se încarcă, panelul numește tema sau pluginul și spune dacă eroarea apare și la vizitatori.
- **Pluginuri plătite** (WPBakery și altele): fără licență activă pe site, vânzătorul refuză descărcarea; panelul spune asta și nu mai încearcă. Arhiva .zip urcată înlocuiește versiunea veche: se instalează fără celelalte pluginuri încărcate și se revine la versiunea veche dacă site-ul nu mai merge.
- **Conectare fără parolă:** un fișier PHP cu nume secret, care se șterge singur la prima deschidere și nu mai e valabil după un minut.
- **Mentenanța** pune și `wp-content/maintenance.php`, pagina „Revenim imediat” (503, doar HTML și CSS), șters la oprire. Dacă site-ul are deja un `maintenance.php` al lui, rămâne al lui.
- **wp-config.php** e modificat de panel, fiindcă PHP-ul site-ului nu îl poate scrie.
- **Limite:** rețelele multisite nu se gestionează; e nevoie de câte un utilizator Linux pe site (nu merge cu `--shared-sites-user`); căutarea și înlocuirea acceptă doar adrese și căi.

#### Accesul la wp-login.php și wp-admin

Implicit intră oricine, în afară de IP-urile blocate. Cu „Doar lista”, vhost-ul primește contexte OpenLiteSpeed cu `accessControl` pentru `/wp-login.php`, `/wp-admin/` și, la alegere, `/xmlrpc.php`: celelalte adrese primesc 403 înainte ca PHP să pornească. Rămân deschise `admin-ajax.php`, `admin-post.php` și fișierele de stil din `wp-admin`, folosite de paginile publice. Lista e separată pentru fiecare domeniu, acceptă IPv4, IPv6 și rețele, iar în spatele Cloudflare se compară adresa reală a vizitatorului. O adresă blocată de protecție (firewall sau lista serverului web) rămâne blocată și când e în listă. 127.0.0.1 e mereu permis, pentru verificările panelului.

Verificat cu OpenLiteSpeed, WordPress 7.2 și WP-CLI reale în stiva de dezvoltare; neverificat cu trafic IPv6.

## Paginile de eroare

Când eroarea vine de la serverul web, vizitatorul vede o pagină din `internal/ols/error.html` (lista e `errorPages` din `internal/ols/errors.go`: 403, 404, 413, 500, 502, 503, 504), la fel pentru toate site-urile. Paginile sunt scrise în `error/` din directorul paginii de suspendare și servite la `/_hpanel-error/`.

- WordPress, Laravel și aplicațiile din spatele unui proxy își păstrează paginile de eroare proprii.
- Un `context` de tip proxy nu preia paginile din vhost, de aceea le are și el. Regula care lasă să treacă `/_hpanel-error/` e prima din rewrite, altfel un 403 dat de o regulă refuză și pagina de eroare.
- Rămân cu pagina serverului cererile refuzate înainte să se știe site-ul (400, 414, 501). Un 500 gol trimis de PHP rămâne gol.

## Operații lungi

O modificare (orice POST, în afară de phpMyAdmin și pgAdmin) se duce până la capăt și dacă pagina se închide între timp. Backupul, restaurarea, importul SQL, deploy-ul Git și pornirea sau crearea aplicațiilor (`Server.long`, `internal/web/long.go`) răspund în cel mult 60 de secunde: dacă nu s-au terminat, continuă în fundal, iar rezultatul vine ca notificare la administrator și la proprietar. Limita e sub cea a Cloudflare (100 de secunde) și a serverului web (5 minute).

## Programarea backup-urilor

- Fiecare destinație are o programare: zilnic (păstrează 3), luni/miercuri/vineri sau marți/joi/sâmbătă (păstrează 5), săptămânal duminica (implicit, păstrează 7). Numărul de copii se poate schimba; ora rulării e comună.
- Destinația „În site” scrie arhive `.tar.gz` (fișiere în `files/`, dump-uri în `databases/`) în `backup/` al fiecărui site, ca proprietarul să le poată descărca. Restaurarea le despachetează în `restore-<dată>/`.
- Disc aproape plin (sub 10% sau sub 2 GB liberi) la o destinație locală sau în site: se șterg întâi copiile cele mai vechi, până la una; dacă backup-ul eșuează cu „no space left”, se păstrează doar ultima copie și se reîncearcă. Se trimite notificare.
- Fișierele private ale site-ului (0600/0700) nu pot fi citite de panel. Înainte de backup și de deploy-ul Git, `siteusers` (operația `access`) rulează `setfacl` ca utilizatorul site-ului și dă acces doar panelului, niciodată la `.ssh` și `.gnupg`. Directoarele altui utilizator pe care site-ul nu le poate citi (de exemplu o copie restaurată de root) sunt sărite, fără eroare. Acestea și `.gunicorn` nu intră în backup. Dacă restic nu poate citi câteva fișiere (codul 3), copia se păstrează și notificarea „Backup incomplet” le listează.

### Importul fișierelor SQL

Fișierul SQL vine din site, deci nu e de încredere. Îl citește `internal/sqldump` și îl rulează comandă cu comandă prin driver, cu contul `<baza>-panel` (cel folosit de phpMyAdmin și pgAdmin), care are acces doar la baza aleasă. Programele `mariadb` și `psql` nu se folosesc: execută și linii `\! comandă`, ca utilizatorul panelului. Comenzile psql din fișier sunt refuzate (în afară de `\restrict`, scris de `pg_dump`).

Teste cu servere reale: `HPANEL_TEST_MARIADB_DSN` și `HPANEL_TEST_POSTGRES_DSN` pentru `go test ./internal/dbm`.

### Import WordPress din FastPanel

Pagina Backup a unui site PHP listează arhivele din `backup/` și `tmp/` (urcate prin SFTP; din `tmp/` se șterg după 72 de ore) și importă perechea arhivă + SQL (`internal/wpimport`, `internal/sites/wpimport.go`, `wpbackups.go`).

- Fișierul SQL se găsește după nume: `utilitati.md.tar.gz` și `utilitati_md.sql.gz`, sau un nume de bază care e începutul domeniului (`exemplu_` pentru `exemplu.md`). Dacă antetul dump-ului numește altă bază decât `wp-config.php`, importul se oprește.
- Totul se pregătește în `tmp/` și într-o bază nouă; fișierele site-ului se înlocuiesc la sfârșit. O eroare înainte de asta șterge baza nouă și nu atinge site-ul. Fișierele vechi se arhivează în `backup/import/<domeniu>/` (ultimele 3 ale fiecărui domeniu); baza veche rămâne.
- Destinația se alege la import: domeniul principal, alt domeniu al site-ului sau un subdomeniu nou. Fără alegere, importul nu pornește. Subdomeniul nou se verifică la început, dar se creează (folder, vhost, DNS Cloudflare, SSL, ca din tab-ul Domenii) abia după ce fișierele și baza sunt gata, ca un backup greșit să nu lase unul gol. Toate domeniile unui site au același utilizator Linux și aceeași versiune de PHP.
- Dump-ul se citește comandă cu comandă și rulează prin driver, cu contul bazei noi, nu cu programul `mariadb`: acela execută și linii `\! comandă`. Se sar `USE`, `CREATE DATABASE`, `GRANT` și altele despre server, se scoate `DEFINER`, iar colațiile MySQL 8 (`utf8mb4_0900_*`) devin `utf8mb4_unicode_520_ci`.
- `wp-config.php`: bază, utilizator și parolă noi, adresa după schema cererii, `FS_METHOD direct`. Restul rămâne, inclusiv cheile. Conexiunea se verifică recitind datele din fișierul scris, apoi se cere prima pagină de la serverul web.
- Adresa și directorul vechi se înlocuiesc în tabele, și în datele serializate PHP (cu lungimile corectate). `guid` nu se schimbă.
- `.htaccess` se creează dacă lipsește (serverul vechi folosea nginx). `object-cache.php` (Redis/Memcached) se dezactivează.
- Nu se importă: rețele multisite și WordPress instalat într-un subdirector.

## Laravel

Pagina Laravel a unui site PHP (`internal/laravel`, `internal/sites/laravel.go`) găsește proiectele, le instalează și le configurează.

- Detectare: `artisan` lângă un `composer.json` care cere `laravel/framework`, în folderul domeniului sau cu un nivel mai jos. Un proiect găsit doar se anunță; servirea se schimbă la apăsarea butonului.
- Se servește doar `public/`: coloana `web_dir` din `sites` și `site_hosts` spune ce parte din folderul domeniului e rădăcina vhost-ului. Golirea domeniului și importul unui WordPress peste el o șterg, împreună cu joburile cron ale proiectului.
- Codul proiectului (Composer, `artisan`) rulează ca utilizatorul site-ului, în sesiunea închisă a terminalului web (`term.Run`), niciodată ca `hpanel`. Din panel se pot porni doar comenzile din lista `LaravelOps`. Parolele nu apar în comenzi: panelul le scrie direct în `.env`. Fără `hpanel-term` sau cu `--shared-sites-user`, pagina spune că Laravel nu e disponibil.
- `composer.phar` se descarcă de la getcomposer.org, se verifică cu `.sha256sum` și se păstrează 7 zile; site-ul primește o copie temporară în `tmp/`.
- Instalare nouă: doar într-un domeniu gol (cu pagina de bun venit). Proiectul se pregătește în `tmp/`, primește bază nouă, `.env` de producție și `APP_KEY`, apoi se mută, se rulează migrările și se cere prima pagină. O eroare înainte de mutare nu lasă nimic în urmă.
- Configurarea unui proiect urcat: pornește extensiile PHP care lipsesc, completează `.env` (copia celui vechi rămâne în `private_html/`), oprește `APP_DEBUG`, rulează `composer install` dacă lipsește `vendor/`. Versiunea de PHP nu se schimbă singură. Bazele PostgreSQL, SQLite sau de pe alt server rămân cum sunt.
- Programatorul și coada sunt joburi cron obișnuite, la un minut; cron nu pornește de două ori același job.
- Deploy-ul Git într-un proiect configurat păstrează `.env`, `storage/` și `vendor/`, apoi rulează `composer install`, migrările (se pot opri) și golirea cache-urilor.
- Configurarea și deploy-ul rulează `composer install --no-scripts`, apoi migrările, apoi scripturile Composer ale proiectului. Scripturile pornesc aplicația, iar multe aplicații (de exemplu cu Filament) citesc o tabelă la fiecare pornire.
- SQLite (`internal/laravel/sqlite.go`): fișierul bazei lipsește de obicei din Git și din arhive. Pagina spune că lipsește și propune o bază MariaDB nouă; fără ea, configurarea creează un fișier gol, rulează migrările și corectează o cale `DB_DATABASE` de pe alt calculator. Un deploy din Git păstrează fișierul, chiar dacă e în `database/`, care se înlocuiește.
- Datele din SQLite în MariaDB (`internal/sites/laravelimport.go`, `sqlite2mysql.php`): când un domeniu trece din Docker pe „Website” și proiectul lui Laravel are o bază SQLite, panoul servește direct `public/`, ia drepturi pe fișierele scrise de containere (`chmod` într-un container al aceleiași imagini), face o bază MariaDB, rulează migrările în ea și pe o copie a fișierului, apoi copiază rândurile într-o singură tranzacție și le numără. Fișierul SQLite rămâne neschimbat; la o eroare, baza nouă și `.env` nou dispar. La fel din pagina Laravel, unde se alege fișierul (`FindSQLite`: întâi cel folosit de proiect, apoi cel mai nou). `APP_KEY` vine din `.env`, din variabilele containerului sau din fișierul `.key` de lângă bază, altfel datele criptate nu s-ar mai citi. Un fișier fără tabelul `migrations` e refuzat: e al altei aplicații sau al unei versiuni vechi.
- Deploy din Git peste un proiect Laravel încă neconfigurat: rămân `.env`, `storage/` și baza SQLite, iar fără `vendor/` în fișierele noi rulează `composer install` (fără migrări).
- Înainte de migrări, configurarea întreabă aplicația ce bază folosește de fapt (`checkAppDB`: încarcă doar `.env` și `config/`). Dacă `.env` nu poate fi citit sau proiectul nu ține cont de `DB_CONNECTION`, pagina spune asta, iar un fișier SQLite lipsă e creat.
- Un proiect poate citi alt fișier decât `.env` (`loadEnvironmentFrom`, de exemplu `runtime/apc.env`). Dacă lipsește, panoul îl face legătură spre `.env`, la configurare, la deploy și la import; dacă există, la alegerea unei baze noi scrie datele ei și acolo, cu o copie în `private_html/`.
- Importul din FastPanel recunoaște singur Laravel: bază nouă cu dump-ul importat, `.env` cu datele și adresa noi, `APP_KEY` neschimbată, Redis/Memcached local înlocuit cu fișiere. Migrările nu se rulează, iar adresele salvate de aplicație în baza de date nu se schimbă. Se refuză arhivele fără `.env` și bazele PostgreSQL.
- Panelul nu compilează Vite (`npm run build`): `public/build` se urcă gata făcut.

## OpenCloud

Un site OpenCloud (`internal/opencloud`, `internal/sites/opencloud.go`) e un site Docker al cărui container îl configurează panelul. Crearea site-ului nu descarcă și nu pornește nimic; asta face abia butonul Instalează.

- **Contul admin.** La prima pornire OpenCloud își scrie utilizatorii în baza de date, dar poate răspunde înainte de asta, iar o bază rămasă goală nu se mai completează. De aceea instalarea așteaptă până când `admin` se poate autentifica (Basic auth, pornit doar la această primă pornire) și abia apoi îl repornește fără parolă în mediu.
- Containerul rulează în Docker rootless, fără capabilități în afară de `DAC_OVERRIDE` și `FOWNER`, cu limită de memorie. Root din container e `hpapps` pe server. Configurația și datele stau în `<site>/opencloud/{config,data}`, iar portul e publicat doar pe 127.0.0.1.
- Setările se țin în baza panelului și devin variabile de mediu la fiecare pornire. Parolele nu se întorc în pagină. Parola admin se uită după prima pornire, pentru că OpenCloud o are în baza lui.
- `opencloud.env` lipit în pagină completează câmpurile și spune ce nu a preluat. `START_ADDITIONAL_SERVICES` nu e citit de OpenCloud, ci de proiectul compose oficial: notificările pornesc cu `OC_ADD_RUN_SERVICES`, pe care îl pune panelul.
- Cheile S3 se verifică prin scrierea și ștergerea unui obiect de probă, SMTP prin conectare și autentificare. OpenCloud pornește și cu chei S3 greșite, dar se oprește la un expeditor invalid.
- Setările noi cu care OpenCloud nu pornește se retrag, iar cele vechi revin.
- Actualizarea e automată (se poate opri din pagină): noaptea, între 4 și 6, panelul descarcă eticheta aleasă și compară versiunea exactă (`nume@digest`) cu cea instalată. Versiunea instalată e ținută minte, deci salvarea unei setări nu aduce alta. O etichetă completă, ca `9.3.0`, nu se mișcă.
- La fiecare actualizare, automată sau cerută, OpenCloud e oprit și fișierele lui sunt păstrate în `opencloud/previous`. Conținutul fișierelor utilizatorilor nu se rescrie niciodată, așa că pentru el ajung legături hard; restul se copiază. Dacă versiunea nouă nu răspunde sau se oprește în primele 15 secunde, revin versiunea și fișierele dinainte, iar acea versiune nu se mai încearcă singură. O actualizare întreruptă de repornirea panelului se anulează la fel. După reușită, copia și imaginea veche se șterg, iar administratorul primește o notificare.
- Fișierele locale folosesc driverul `decomposed`, nu `posix` (implicit în OpenCloud): `posix` ține date în atribute extinse, pe care arhivele le pierd. Între S3 și disc nu se poate muta nimic după instalare.
- Backup: OpenCloud e oprit cât se copiază și repornit la sfârșit, chiar dacă panelul a fost repornit între timp. Arhivele păstrează legăturile dintre folderele lui (`files.KeptLink`), fără de care ar părea goale. Conținutul fișierelor din S3 nu intră în backup. Restaurarea lasă fișierele dinainte în `restore-inainte-<data>`.
- Coșul se golește doar la comanda `trash-bin purge-expired`, pe care panelul o dă o dată pe zi.
- OpenCloud își cere cheile de login de la adresa publică. În container, domeniul duce direct la adresa serverului, ca să meargă și din spatele unui NAT. Dacă adresa serverului se schimbă, „Salvează și repornește” o pune pe cea nouă. O adresă din 172.17.0.0/16 (rețeaua Docker) nu merge.
- Protecția: cererile acceptate de OpenCloud la fișiere (sute de cereri de sincronizare, fișiere numite `.env`) nu se numără ca atacuri. O parolă greșită (204 la `/signin/v1/identifier/_/logon`) se numără. Filtrul web e oprit implicit pe aceste site-uri.
- Canalul implicit e `rolling`: din aprilie 2027, versiunile stabile noi cer abonament.

## Încărcări și antivirus

- **Fișiere mari prin Cloudflare:** Cloudflare refuză cu „413 Payload Too Large” orice cerere peste 100 MB (Free și Pro; 200 MB pe Business), înainte să ajungă la server. De aceea `static/upload.js` trimite corpul unui formular cu fișiere de peste 8 MB în bucăți de 8 MB la `/upload-parts` (fiecare bucată e reîncercată dacă se pierde), apoi trimite formularul gol la adresa lui, cu `?hp_body=<id>`. `internal/web/parts.go` pune bucățile în locul corpului, deci pagina care primește formularul nu știe diferența: merge la fel pentru Fișiere, arhivele WordPress, importul bazelor de date (toate până la 2 GB) și phpMyAdmin (până la 520 MB; scriptul e adăugat prin `config.footer.inc.php`). Bucățile aparțin unei singure sesiuni și unei singure unelte, stau în `/var/lib/hpanel/uploads`, cel mult 3 încărcări neterminate de sesiune, și se șterg după o oră. Încărcările directe din pgAdmin și cele făcute de site-urile înseși rămân cu limita Cloudflare.
- **Import în baza de date:** butonul „Importă” al fiecărei baze listează fișierele găsite (`Manager.FindDBFiles`): SQL (și `.gz`) și SQLite din `tmp/`, din `backup/` și din `database/` al fiecărui proiect Laravel (plus orice SQLite cu date din proiect, ex. `storage/app/data`); altfel, fișierul vine de pe calculator. `ImportDB` salvează întâi baza, dacă are tabele, în `tmp/inainte-de-import-<bază>-<dată>.sql.gz` (72 de ore; apare și ea în listă, deci se poate reveni). SQLite e citit de `internal/sqlite2my` dintr-o copie privată, cu `trusted_schema` oprit, și merge doar în MariaDB: tabelele lipsă se creează (tipul vine din declarație și din valorile reale; ce nu e text UTF-8 valid devine `LONGBLOB`, fiindcă PHP scrie fișierele binare ca text), cele existente își schimbă conținutul într-o singură tranzacție, `migrations` existent rămâne. La o eroare baza rămâne cum era. Nu se mută view-urile, triggerele, indexurile parțiale și cele de căutare; datele cu fus orar devin UTC.
- Directoarele unui site: `public_html/`, `private_html/`, `tmp/`, `logs/`, `backup/` (plus `app/`, `data/` la aplicații). În rădăcina site-ului nu se pot încărca sau crea fișiere (nici din panel, nici prin SFTP).
- Încărcarea din panel e permisă doar în `tmp/`, `public_html/`, `private_html/`, `app/` și `data/`. O arhivă (zip, tar, tar.gz) urcată în `public_html/` se poate dezarhiva automat; arhiva rămâne în `tmp/`. Dezarhivarea refuză căile care ies din director (zip-slip) și link-urile simbolice (în afară de cele lăsate de fișierele secrete mutate) și are limite (10 GiB, 200000 fișiere).
- `tmp/` se golește automat: din oră în oră se șterge ce stă acolo neschimbat de peste 72 de ore. Contează și data la care a ajuns acolo (ctime), nu doar data fișierului: ce iese dintr-o arhivă poate avea ani, iar o instalare în curs și-ar pierde fișierele.
- Antivirus: ClamAV (open source), daemonul `clamd` doar pe 127.0.0.1:3310, cu prioritate minimă (Nice 19, IO idle, CPUWeight 10) și 2 fire. Fiecare fișier urcat din panel e scanat înainte să ajungă la destinație; dacă clamd nu răspunde, încărcarea e refuzată. Fișierele urcate prin SFTP sunt scanate la închidere, iar cele infectate se șterg. Orice detecție trimite notificare (e-mail/Telegram). Dacă semnăturile nu se pot descărca la instalare (clamav.net limitează descărcările per adresă), încărcările merg nescanate până le aduce freshclam; atunci `hpanel-clamav-late.path` pornește clamd și scanarea, fără altă intervenție.
- Se instalează doar pe servere cu cel puțin ~2 GB RAM (semnăturile ocupă ~1 GB); `--no-antivirus` îl sare.
- **Linux Malware Detect** (LMD, `maldet`, GPL) se instalează lângă ClamAV, și pe serverele mici (`install/antivirus/setup-maldet.sh`, din rfxn.com sau, de rezervă, versiunea fixată de pe GitHub; apoi se actualizează singur). Cele două sunt legate în ambele sensuri: LMD își copiază semnăturile (`rfxn.*`, shell-uri PHP, mailere, defacement-uri) în baza ClamAV, deci scanările clamd ale panelului (încărcări, SFTP, carantina de e-mail) le găsesc și pe ele; iar LMD scanează site-urile cu motorul ClamAV (`clamdscan --fdpass`) plus motorul lui.
- Scanările rulează ca root din `hpanel-malware-scan.timer`: din oră în oră fișierele schimbate în ultima zi, o dată pe săptămână toate, cu Nice 19 și I/O idle, fără daemon inotify (RAM puțin). Fișierele găsite sunt mutate în carantina LMD (`/usr/local/maldetect/quarantine`, fără „curățare”). Root scrie rapoartele JSON în `/var/lib/hpanel-state/malware`; panelul le citește în fiecare minut, le leagă de site și trimite notificare. LMD 1.6.6 nu are `--json-report`: detecțiile se citesc din `sess/session.<ID>` și `session.hits.<ID>`, inclusiv nume de fișiere cu spații.
- Pagina **Antivirus** (admin): starea ClamAV și LMD, „Scanează acum” (tot sau un site), detecțiile cu restaurare (opțional „fals pozitiv”, adăugat ancorat în `ignore_paths`) sau ștergere definitivă, ultimele scanări. Cererile panelului trec prin `/var/lib/hpanel/run/malware` → `hpanel-malware.path` → `hpanel malware-apply` (root), care validează din nou fiecare cale. Restaurarea se face în Go prin `os.Root`, nu cu `mv` ca root: nu urmează link-uri puse de site și nu suprascrie. Dacă o restaurare sau o ștergere eșuează, detecția se redeschide. Pagina site-ului arată detecțiile deschise și are buton de scanare; carantina de e-mail pornește și o scanare LMD completă a site-ului.

## Fișiere secrete: `private_html/`

Fiecare site are, lângă `public_html/`, directorul `private_html/`, care nu e servit niciodată pe web. Site-urile existente îl primesc la pornirea panelului.

**Cum se citesc.** Fișierele se citesc direct de pe disc, nu prin web:

- PHP: `dirname($_SERVER['DOCUMENT_ROOT'], 2) . '/private_html/…'` (fără `, 2` la site-urile servite direct din `public_html/`). E în `open_basedir`-ul site-ului.
- Python, Rust, cron și terminal: `/home/<domeniu>/private_html/…`, ca utilizatorul site-ului.
- Node.js și Docker: `/private_html/`, montat doar pentru citire. Containerele existente îl primesc la următoarea reinstalare. Proiectele compose își montează singure directoarele.

**Cine are acces.** ACL-ul directorului cuprinde doar utilizatorul site-ului, panelul și, la aplicațiile în container, `hpapps`. Workerii OpenLiteSpeed (`lswrkr`, `hpsites`) nu îl pot citi, spre deosebire de restul site-ului. Panelul pune ACL-ul la fiecare căutare, prin descriptorul directorului deschis, ca un link pus în locul lui să nu ducă la directorul altui site. Dacă directorul a fost făcut de site (din terminal), conținutul trece într-unul al panelului.

**Mutarea automată** (`internal/files/private.go`, site-uri PHP, CMS și statice). Un secret găsit în `public_html/<cale>` (calea începe cu folderul domeniului) se mută în `private_html/din_public/<cale>` și în locul lui rămâne un link simbolic relativ:

- aplicația citește și scrie pe calea veche (Laravel găsește `.env`), fără nicio modificare;
- OpenLiteSpeed urmează link-ul, dar nu are drept de citire: răspunde 403;
- înlocuirea e atomică (al doilea nume, apoi link-ul peste primul). Când nucleul refuză al doilea nume (fișier al altui utilizator, fără drept de scriere pentru panel), sunt două redenumiri succesive.

Se mută: `.env` și variantele lui (nu `.env.example`), cheile private (după conținut la `.pem`, `.key`, `.crt`, `.ovpn`, `id_*`; după nume la `.p12`, `.pfx`, `.jks`, `.ppk`, `.kdbx`), conturile de serviciu JSON cu cheie privată, `auth.json` și `.npmrc` cu tokenuri, `.pgpass`, `.my.cnf`, copiile configurațiilor PHP (`wp-config.php.bak`) și copiile de baze de date (`.sql`, `.sql.gz`, recunoscute după antet).

Nu se mută:

- fișierele `.php` active, inclusiv `wp-config.php`: serverul le execută, nu le arată, iar mutarea le-ar schimba `__DIR__`;
- `.htpasswd`: îl citește serverul web, care îl refuză vizitatorilor;
- `vendor/`, `node_modules/`, `wp-admin/`, `wp-includes/` și `.git/`: nu sunt căutate.

Căutarea pornește imediat după încărcare, salvare sau redenumire din panel, SFTP și deploy din Git, și la 10 minute pentru fișierele scrise de PHP sau din terminal. Până atunci, numele cunoscute (`.env`, `id_rsa`, `.p12`, `*.php.bak`) sunt refuzate prin rewrite. Un secret recunoscut doar după conținut (de exemplu un JSON) poate fi descărcat până la căutare.

Dacă apare din nou un fișier peste link, cel nou devine cel curent, iar cel vechi rămâne în `private_html/inlocuite/<data>/`. Un deploy din Git păstrează link-urile. Arhivele de backup din site le includ.

Fila „Secrete” arată ce s-a mutat și de ce. De acolo se poate muta un fișier înapoi (rămâne public până la „Protejează din nou”), reface link-ul sau opri mutarea automată pentru un site. Fiecare mutare trimite o notificare, cu sfatul de a schimba parolele care au putut fi descărcate.

Cu `--shared-sites-user`, serverul web are același grup ca site-urile și ACL-ul nu poate face diferența: căile mutate sunt refuzate una câte una prin rewrite.

## Structura codului

```
cmd/hpanel/            CLI: serve | admin | apply | reload | cron-daemon | ols-prepare (doar instalator)
internal/config        /etc/hpanel/config.json
internal/store         SQLite: utilizatori și roluri, sesiuni, site-uri, baze, e-mail, jurnal
internal/auth          bcrypt, TOTP + coduri de rezervă, sesiuni (token hash-uit în DB), CSRF, rate limit
internal/validate      domenii, identificatori SQL, slug-uri
internal/ols           randare vhost + main.conf, cerere reload
internal/sites         ciclul de viață al unui site (creare, SSL, baze, ștergere)
internal/dbm           MariaDB
internal/ssl           acme.sh
internal/files         file manager prin os.Root (nu poate ieși din directorul site-ului)
internal/notify        e-mail prin Exim local
internal/mail          fișierele citite de Exim/Dovecot, DKIM, SHA512-CRYPT
internal/malware       Linux Malware Detect: cereri, rapoarte, partea root (malware-apply / malware-scan)
internal/vulnscan      vulnerabilități: ce rulează un site și căutarea în bazele publice
internal/outmail       limitele de trimitere ale site-urilor (outsites) și coada Exim pentru carantină
internal/osupdate      actualizările de securitate ale sistemului (jumătatea root și fișierele comune)
internal/opencloud     setările OpenCloud, citirea opencloud.env, verificarea S3 și SMTP
internal/laravel       detectarea proiectelor Laravel, .env, versiunea PHP cerută, composer.phar
internal/web           handlere HTTP + șabloane
internal/docker        client minimal pentru API-ul Docker (socket unix)
internal/cloudflare    client DNS Cloudflare
internal/cron          parser cron + daemon (rulează ca hpsites)
internal/pagecache     cache de pagini: regulile OLS și fișierul PHP care hotărăsc ce se păstrează
internal/waf           filtrul web: regulile OWASP CRS, excepțiile, jurnalul și modulul hpanel_body
internal/pyapp         site-uri Python și Rust: daemonul root și py-exec (mediu virtual, gunicorn/uvicorn, cargo)
internal/sftpd         server SFTP integrat, conturi virtuale
internal/backup        restic (local, S3, Google Drive prin rclone)
install/               install.sh, update.sh, unități systemd
deploy/dev/            stiva locală: OLS real + MariaDB în Docker
```

## Health check pentru site-uri

Panel → Health check (`internal/health`, `internal/sites/health.go`). La fiecare 5 minute (1, 5, 15, 30 sau oprit) panelul încarcă pagina fiecărui domeniu de două ori:

1. **local**, pe `127.0.0.1`, prin OpenLiteSpeed, cu numele domeniului (SNI și `Host`);
2. **pe drumul vizitatorilor**: adresa vine de la DNS-ul public (1.1.1.1, 8.8.8.8, apoi resolverul serverului), iar cererea merge prin Cloudflare sau la IP-ul public.

Diferența arată unde se rupe: DNS → Cloudflare → legătura Cloudflare–server → serverul web → pagina. Codurile 520–530 ale Cloudflare sunt traduse în cauze. La o problemă pe legătură se mai citesc IP-ul din contul Cloudflare (dacă există token) și ruta spre Cloudflare (ca `tracepath`, fără privilegii).

- Pagina e bună dacă răspunde cu un cod sub 400 (sau 401) și nu e goală. Calea verificată se alege per domeniu, implicit `/`.
- Notificare (e-mail, Telegram) după două eșecuri la rând, la un minut, și încă una la revenire. Căderile din aceeași rundă vin într-un singur mesaj. Starea e în SQLite, deci o repornire nu repetă mesajele.
- Un domeniu al cărui DNS nu a dus niciodată aici apare „DNS nesetat” și nu produce notificări. Site-urile suspendate și cele mai noi de 10 minute nu se verifică automat.
- Cererile pleacă doar spre acest server și spre rețelele Cloudflare: altă adresă pusă în DNS sau într-o redirecționare nu e contactată (SSRF).
- **Limite:** pentru site-urile fără Cloudflare verificarea pornește tot de pe server, deci nu vede un firewall al furnizorului sau o cădere a legăturii lui la Internet; dacă serverul întreg e oprit, nu pleacă nicio notificare. Ruta e cea de ieșire, iar cea de întoarcere poate fi alta.

## Logurile site-urilor

`logs/` din fiecare site: `access.log`, `error.log` (plus `<gazdă>-access.log` și `<gazdă>-error.log` la celelalte domenii), `cron.log` și, la site-urile PHP, `php-error.log`: erorile PHP nu se arată vizitatorilor, iar aplicația își poate alege alt fișier (`ini_set`, ca WordPress cu `WP_DEBUG_LOG`). Codul: `internal/sitelogs`, `internal/sites/logs.go`, `internal/web/logs.go`.

- **Pagina** arată ultimele 100, 300 sau 500 de rânduri. Citește cel mult 512 KB de la sfârșitul fiecărui fișier și taie rândurile peste 2000 de caractere, deci durează la fel pentru orice mărime. Restul se descarcă, trimis pe bucăți, fără să fie ținut în memorie. Imediat după rotire, rândurile care lipsesc vin din ultima arhivă.
- **Live**: pagina cere la 2 secunde doar rândurile adăugate (`/sites/{id}/logs/live`), dând înapoi poziția la care a ajuns (`inode-octet`). Dacă fișierul a fost rotit, golit sau a crescut cu peste 512 KB, primește din nou ultimele rânduri, iar browserul adaugă doar ce lipsește. Nu cere nimic cât fila e ascunsă, cât e oprit sau până nu vine răspunsul dinainte. Logurile Docker nu au poziție: se cer la 5 secunde și se trimit doar dacă s-au schimbat. La compose se citesc prin API (`ProjectLogs`), în ordinea orei, fără să pornească `docker compose`. S-a ales întrebarea repetată în loc de o conexiune deschisă, ca să nu depindă de OpenLiteSpeed sau Cloudflare.
- **Rotirea** se face în fiecare zi după miezul nopții și când un fișier trece de limită (Setări → Loguri, implicit 10 MB). Mărimea o verifică OpenLiteSpeed la 30 de secunde, iar panelul la 5 minute, pentru toate logurile. Arhivele au numele date de OpenLiteSpeed (`access.log.2026_12_31`, apoi `.01`, `.02`). Panelul doar redenumește fișierul: OpenLiteSpeed observă singur și deschide unul nou, fără reload și fără cereri pierdute.
- **Arhivele** se comprimă cu gzip, în afară de cea mai nouă, și se descarcă necomprimate. Se șterg după 30 de zile (se poate alege) sau când trec împreună de 500 MB pe site.
- Site-ul poate scrie în `logs/`, deci panelul umblă acolo doar prin `os.Root` și deschide numai fișiere obișnuite: un link spre baza panelului nu poate fi citit sau descărcat.
- Protecția la atacuri citește alt log (`/var/log/hpanel-web/access.log`), care nu e atins de această rotire. Logurile aplicațiilor Python/Rust (5 MB și o copie) și Docker (3 fișiere de 10 MB) au rotirea lor.

## Expirarea certificatelor SSL

Panel → Health check → „Certificate SSL” (`internal/sites/certwatch.go`, `internal/certscan`). Se urmăresc:

1. **certificatele panelului** (site-uri, subdomenii, panel), care se reînnoiesc singure;
2. **certificatul primit de vizitatori**, luat la fiecare health check. Prin Cloudflare e altul decât cel de pe server; dacă e chiar cel al panelului, apare o singură dată;
3. **certificatele din fișierele site-urilor**: numai `/home`, fișiere `.pem`, `.crt`, `.cer`, `.cert`, `.der`. Restul serverului nu se caută: acolo sunt doar chei și certificate venite cu pachetele sistemului.

- **`hpanel-cert-scan.service` (root, oneshot)** e pornit zilnic de un timer și de `hpanel-cert-scan.path` (butonul „Caută acum”). Root e necesar pentru că multe certificate se pot citi doar de proprietar. Are numai `CAP_DAC_READ_SEARCH`, fără rețea, și scrie doar `/var/lib/hpanel-state/certs.json`: nume, emitent, date, căi. Cheile private nu ajung în raport.
- Se sar autoritățile fără cheie alături, bibliotecile (`node_modules`, `vendor`…), containerele și backup-urile. Același certificat în mai multe fișiere apare o dată. Fișierele PKCS#12/JKS au parolă și nu se citesc.
- **Notificări** (e-mail, Telegram) la 30, 15, 3, 2 și 1 zile și la expirare, câte una pentru fiecare prag; cele din aceeași oră vin într-un mesaj. Un certificat reînnoit o ia de la capăt. Alertele se pot opri pentru fiecare certificat.
- **Pragul de 30 de zile** se sare la certificatele cu durata sub 90 de zile și la ale Cloudflare, iar la cele de 90 de zile vine cu o zi mai târziu: reînnoirea automată se face la o treime din durată, deci altfel fiecare reînnoire normală ar trimite o alertă. Regula e aceeași pentru celelalte praguri (`level`).
- Un fișier deja expirat când e găsit sau înlocuit de un certificat mai nou pentru aceleași nume e doar arătat.
- Clienții văd numai certificatele domeniilor lor; căile din server le vede doar adminul.

## Vulnerabilități

Panel → Vulnerabilități (`internal/vulnscan`, `internal/sites/vulns.go`). În fiecare noapte (implicit la 02:00, ora serverului) panelul citește fișierele fiecărui site, află ce rulează și în ce versiune, apoi întreabă bazele publice. Pentru fiecare componentă arată versiunea curentă și cea mai mică versiune fără probleme cunoscute.

| Ce se caută | De unde se află versiunea | Baza |
|---|---|---|
| WordPress, pluginuri, teme | `version.php`, antetele pluginurilor și temelor | wpvulnerability.net |
| Drupal, Joomla, PrestaShop, OpenCart, phpMyAdmin | fișierul de versiune al fiecăruia | OSV |
| pachete Composer | `vendor/composer/installed.json`, altfel `composer.lock` | OSV |
| pachete npm (Node.js, Docker din Git) | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | OSV |
| pachete Python | `requirements.txt` (versiuni fixate), apoi `venv` | OSV |
| pachete Rust | `Cargo.lock` | OSV |
| PHP, Node.js, Python | versiunea aleasă în panel | endoflife.date (doar sfârșitul suportului) |

- Bazele sunt gratuite și fără cont. Spre ele pleacă doar nume și versiuni de componente, niciodată domeniul.
- **Blocarea automată.** Site-ul se blochează când problema permite oricui din Internet să-l preia: din rețea, fără cont și fără ca cineva să dea click, cu modificarea site-ului (vectorul CVSS). La platforme, pluginuri și teme e nevoie de gravitate critică sau de atacuri reale. La biblioteci numai atacuri reale contează (lista CISA KEV): multe biblioteci au vulnerabilități „critice” în funcții pe care site-ul nu le folosește.
- **Timp pentru actualizare** (implicit 7 zile, 0–7 din setări; `internal/gate`, `internal/sites/vulngate.go`). Site-ul blocat nu se oprește imediat: se închide pentru boți și scripturi, iar oamenii intră, și în administrare. OpenLiteSpeed trimite orice cerere fără cookie-ul `hpanel_gate` la panel, care răspunde cu 503 și o pagină ce pune browserul să facă un calcul scurt (SHA-256, 16 biți); răspunsul corect aduce cookie-ul, valabil o zi. Regula e prima din vhost, înaintea cache-ului, a `.htaccess` și a oricărui cod al site-ului. Cererea merge la panel, nu la o pagină de eroare OLS: aceea ar trece prin `.htaccess`, deci prin codul vulnerabil. După termen site-ul se oprește de tot; adminul îl poate redeschide 7 zile.
  - Nu trec: webhook-uri (confirmări automate de plată), API-uri, aplicații, cron prin HTTP din afară, motoare de căutare (503 cu `Retry-After`, deci revin).
  - Limită: oprește programele care trimit cereri, nu pe cineva care folosește un browser adevărat. Cookie-ul e comun tuturor vizitatorilor unui site, pentru că OLS nu poate verifica semnături.
  - Un site oprit înainte să existe termenul, sau cu termenul 0, primește zilele la prima verificare după ce ele există.
- **Remedierea.** Cât e oprit de tot, fișierele se pot modifica (file manager, SFTP, terminal, Git), dar site-ul nu se poate publica: nici proprietarul, nici adminul nu îl pot porni din pagina site-ului. „Am remediat, verifică” scanează din nou și îl pornește numai dacă problema a dispărut. O bază care nu răspunde sau un fișier făcut necitibil nu trec drept remediere. Adminul îl poate porni și fără remediere, cu un motiv scris; riscul acceptat e valabil doar pentru vulnerabilitățile de atunci.
- Carantina de e-mail și oprirea pentru vulnerabilități pot exista împreună: site-ul pornește după ce se termină amândouă, și numai dacă nu fusese oprit de mână înainte.
- **Notificări:** adminul primește un mesaj pentru toate site-urile (e-mail, Telegram); fiecare client cu adresă de e-mail primește unul pentru site-ul lui. Se anunță problemele noi de gravitate medie sau mai mare, apoi o dată pe săptămână cât rămân unele ridicate sau critice.
- O scanare ratată mai mult de 3 ore așteaptă noaptea următoare, ca un site să nu fie oprit la prânz după o repornire a panelului.
- Fișierele site-urilor se deschid prin `os.Root`, doar cele obișnuite: un link spre afara site-ului sau un pipe nu păcălesc și nu blochează scanarea.
- **Limite:** se compară versiuni, nu se testează site-ul; codul propriu și imaginile Docker gata făcute nu se verifică, iar o componentă cu antetul modificat apare cu versiunea scrisă acolo. Bibliotecile din interiorul pluginurilor WordPress nu se listează separat.

## Securitatea panelului

- Login cu bcrypt (cost 12), blocare după 5 încercări greșite / 10 min per IP (parolă sau cod 2FA).
- 2FA opțional per cont (TOTP, RFC 6238): pasul al doilea are un token separat de 5 minute; un cod nu poate fi folosit de două ori; 8 coduri de rezervă stocate ca hash. Pierderea telefonului: un administrator dezactivează 2FA din „Utilizatori”, iar pentru ultimul administrator `hpanel admin <nume>` (ca `hpanel`) resetează parola și 2FA.
- Captcha la login (opțional): Cloudflare Turnstile sau Google reCAPTCHA v2. Cheile vin din Setări sau din `/etc/hpanel/hpanel.env` (`TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET`, `RECAPTCHA_SITE_KEY`, `RECAPTCHA_SECRET`, root:hpanel 0640); setările au prioritate. Tokenul e verificat pe server (siteverify) înainte de parolă; CSP-ul paginii de login permite doar originile furnizorului ales. Dacă cheile sunt greșite și nimeni nu mai intră, `hpanel captcha-off` (ca `hpanel`) îl dezactivează.
- Actualizare automată (implicit pornită; `--no-auto-update` o oprește): `hpanel-update.timer` rulează ca root, la fiecare oră, `install/update.sh` din clona `/opt/hpanel/src`. Clona e a lui root, iar `hpanel` nu poate scrie în ea. Urmărește doar branch-ul `main`, fără opțiune de a alege altul; notificarea arată titlul pull request-ului instalat. Versiunea afișată e numărul de commituri din `main`, același cu cel de pe pagina repository-ului din GitHub. Când `main` are un commit nou, scriptul rulează din nou installerul cu argumentele salvate în `/etc/hpanel/install.args` (root 0600). Apoi verifică dacă panelul răspunde. Dacă installerul eșuează sau panelul nu răspunde, revine la commitul anterior și rulează installerul din nou. Panelul poate doar să ceară o verificare, scriind un fișier urmărit de `hpanel-update.path` (butonul „Verifică acum” sau webhook-ul). Webhook: `POST https://<panel>/hooks/update/<secret>`, adresa e în Setări → Actualizări; pornește aceeași verificare, ignoră push-urile în alte ramuri și nu folosește altceva din cerere. Dacă `main` se schimbă în timpul unei actualizări, scriptul o ia de la capăt (cel mult de trei ori). Rezultatul ajunge în `/var/lib/hpanel/run/update-status`, iar logul în `/var/log/hpanel-update.log`. La fiecare actualizare, OLS e repornit (câteva secunde).
- Roluri: administrator (tot) și client (doar site-urile atribuite; nu creează și nu șterge site-uri, nu vede setările, Cloudflare sau destinațiile de backup). Un site al altcuiva răspunde 404, la fel ca unul inexistent.
- Jurnal de acțiuni: fiecare POST (utilizator, IP, cale), ultimele 5000; valorile din formulare nu se salvează.
- Schimbarea parolei închide celelalte sesiuni ale contului.
- Cookie de sesiune `HttpOnly`, `Secure`, `SameSite=Strict`; în DB se ține doar hash-ul tokenului.
- CSRF pe fiecare POST. Mesajele după acțiuni circulă printr-un cookie de o singură folosință, nu prin URL.
- Header-e: CSP strict, `X-Frame-Options: DENY`, HSTS, `nosniff`.
- File manager-ul folosește `os.Root`: `..`, căi absolute și symlink-uri spre afara site-ului sunt refuzate. `chmod` nu poate seta setuid/setgid/sticky.
- Ștergerea unui site cere tastarea domeniului.

## Închiderea avertizărilor

Orice avertizare din panel (`.alert`) are un buton × care o ascunde până la următoarea logare. `static/app.js` ține în browser (`localStorage`, cheia `hp-closed`) doar un hash al textului fiecăreia, împreună cu un semn al logării curente (`data-login`, derivat din sesiune, fără să o dezvăluie). La altă logare semnul diferă și lista nu mai contează. Închiderea privește doar browserul acela; notificările și insignele din meniu nu se schimbă.

- O avertizare cu alt text (o eroare nouă, altă dată) apare din nou. Banda „Atac în desfășurare” e ținută minte după atacuri (`data-close-id`), pe toate paginile: un atac nou o arată iar.
- Fără buton: progresul unei operații (`data-poll`), avertizările din dialoguri și cele cu `data-keep`, care țin locul conținutului („Serverul de e-mail nu e instalat”) sau spun ce urmează să facă formularul de lângă ele.

## Ce a fost verificat și ce nu

**Verificat local cu OpenLiteSpeed 1.9 real** (stiva din `deploy/dev`, imaginea oficială `litespeedtech/openlitespeed`, MariaDB 11):

- `include` cu listener-e și vhost-uri generate; reload prin fișierul-trigger;
- panelul pe 443 prin OLS, redirect 80 → 443, alias `panel.<domeniu>`;
- PHP rulează ca `hpsites`, `open_basedir` activ, **nu** poate citi baza panelului sau cheile TLS, `umask 002` funcționează (fișiere 0664, directoare 2775), conexiune MariaDB din PHP;
- aplicație Node.js 22, container nginx și reverse proxy, servite prin OLS;
- e-mail (Exim 4.99 + Dovecot 2.4, plus Dovecot 2.3 pe Ubuntu 24.04): primire pe 25 și prin alias, relay refuzat, trimitere autentificată pe 587/465 (expeditor fals refuzat), IMAP/POP3 doar prin TLS, cotă, semnătură DKIM verificată cu cheia publicată;
- 2FA prin OLS (cod QR, pasul al doilea, resetare din CLI); cont MariaDB fără `FILE`/`SUPER`/`SHUTDOWN`/`CONNECTION ADMIN`, cu creare de baze, backup, restaurare și import de dump cu trigger care merg în continuare;
- cron rulat ca `hpsites` cu PHP-ul serverului; SFTP cu cheie (exec și ieșirea din director refuzate, fișierul urcat servit de OLS); backup restic local, restaurare și import SQL;
- fără erori sau avertismente OLS pentru directivele generate (inclusiv `websocket`, `umask`).

- protecția contra atacurilor, cu tabelul nftables real în containerul de test și `hpanel-shield.service` sub systemd: parole pe un sshd real (prin journald), scanare cu nmap, SQL injection, path traversal, scanare de 404-uri, flood de conexiuni, parole pe panel, SFTP și SMTP AUTH, relay, atacator și vizitator prin Cloudflare simulat, header `CF-Connecting-IP` falsificat, treptele până la permanent, deblocare, repornire (blocările rămân) și descărcarea tuturor listelor publice;

- site-uri Python, cu instalatorul complet pe Ubuntu 24.04 și Rocky 9 (containere systemd): Flask, FastAPI și Django create din panel, administrarea Django prin HTTPS, fișiere statice, WebSocket, deploy din Git, comandă proprie, schimbarea versiunii, oprire, suspendare, ștergere, 1440 de cereri cu 36 de clienți simultani fără erori și izolarea între site-uri. **Neverificate:** limita de memorie prin cgroup v2 (mediul de test are cgroup v1).
- site-uri Rust, cu instalatorul complet pe Rocky 9 (instalare nouă) și Ubuntu 24.04 (actualizare): Axum, Actix și Rocket create din panel, 1440 de cereri cu 36 de clienți simultani fără erori, versiune care nu se compilează (cea veche rămâne), deploy din Git, proiect cu mai multe programe, comandă proprie, terminal, backup, oprire, suspendare, ștergere, izolare, `--no-rust`. **Neverificate:** limita de memorie prin cgroup v2.
- domenii și subdomenii, în stiva de dezvoltare, cu un utilizator per site: PHP, scriere, secrete, loguri și suspendare per folder, WordPress instalat în folderul domeniului, mutarea unui site vechi cu `.htaccess` și `.env`;
- `private_html` și mutarea automată, în stiva de dezvoltare, cu un utilizator per site și cu utilizatorul comun: 403 din browser și conținutul corect din PHP pe calea veche, scriere prin link, `private_html` făcut de site, link spre alt site pus în locul lui. **Neverificată:** montarea în containere rootless.
- instalatorul complet și actualizările de securitate reale, în containere systemd cu Ubuntu 24.04, Rocky 9 și Rocky 10 (fără SELinux): pachete vechi aduse la zi, OpenLiteSpeed 1.9.1 → 1.9.6 pe Rocky, revenirea la versiunea veche pe Ubuntu cu o versiune stricată intenționat, panelul și un site PHP funcționale după aceea

- extensii PHP și php.ini per site, cu instalatorul complet pe Rocky 10 (instalare nouă) și Ubuntu 24.04 (actualizare din versiunea dinainte), PHP 8.6: două site-uri cu extensii și limite diferite în același timp, valorile implicite, cron, terminal, revenirea la implicite; fiecare din cele 53 (Rocky) și 22 (Ubuntu) de extensii lsphp 8.5 pornită separat.
- Laravel 13 real, în stiva de dezvoltare, cu PHP 8.5 și un utilizator per site: instalare la site nou, comenzile din pagină, programatorul din cron, mentenanță, proiect urcat fără `vendor/`, import al unui backup în formatul FastPanel într-un subdomeniu nou. **Neverificat:** un backup FastPanel adevărat cu Laravel;
- cache de pagini, cu OpenLiteSpeed 1.9.6 și WordPress reale: 37 de verificări în WordPress (autentificat, articole, comentarii, teme, meniuri, telefon) și 43 de cazuri PHP (sesiuni, cookie-uri, antete, erori, pagini trimise pe bucăți), HTTP și HTTPS, subdomenii, pornit și oprit de 6 ori sub 6.500 de cereri fără erori; cu instalatorul complet pe Rocky 10 (instalare nouă și actualizare) și Ubuntu 24.04 (actualizare din versiunea dinainte). **Neverificat:** HTTP/3;
- health check, cu OpenLiteSpeed real și un Cloudflare simulat: site bun, eroare 500, eroarea 522, revenire, e-mailurile, plus ruta prin routere în namespace-uri de rețea, fără privilegii. **Neverificat:** Cloudflare real;
- alertele de atac, cu OpenLiteSpeed și nftables reale: 6 adrese atacatoare și un val de trafic de pe patru adrese aflate sub limită, mesajele către proprietar și administrator (server SMTP de test), pagina și banda din panel. **Neverificat:** Telegram real, trafic prin Cloudflare real;

- testul complet dinaintea producției, cu instalatorul complet pe Rocky 10 și Ubuntu 24.04 (containere systemd): 8 site-uri (HTML, PHP, WordPress, Flask, Rust, Node.js, Docker, reverse proxy), 20 de feluri de atac de la adrese diferite, vulnerabilitate reală oprită automat, malware, backup și restaurare după dezastru, deploy din Git, e-mail cu Exim real, carantină, 2FA, toate notificările (SMTP și Telegram de test), dezinstalare.

- OpenCloud 9.3.0 real, prin OpenLiteSpeed. Cu instalatorul complet pe Ubuntu 24.04 (container systemd, Docker rootless, un utilizator per site): instalare, login în browser, backup și restaurare din restic și din arhivă, parola admin, repornire după un backup întrerupt, golirea coșului, ștergere. În stiva de dezvoltare: WebDAV, încărcări TUS de 150 MB, fișiere numite `.env` și `wp-login.php`, S3 (rclone), notificare prin SMTP de test, actualizare 8.0.0 → 9.3.0 pornită singură, revenirea la 8.0.0 după un defect simulat și după oprirea panelului în mijlocul actualizării. Pe Rocky 10 cu SELinux: instalare, fișier urcat și citit. **Neverificate:** un furnizor S3 real, aplicațiile de desktop și telefon, certificat real, mutarea datelor dintr-o instalare OpenCloud existentă;

- filtrul web, cu OpenLiteSpeed 1.9.6 și ModSecurity reale (Ubuntu 26.04, stiva de dezvoltare): 24 de atacuri și 17 cereri obișnuite, corpuri trimise în bucăți, mari și chunked, HTTP/1.1 și HTTP/2, reverse proxy, WordPress real (instalare, editor, media, pluginuri, setări, comentarii), modurile, excepțiile, blocarea IP-ului; pe Rocky 9, pachetele și ambele module. Cu instalatorul complet pe Ubuntu 24.04 și Rocky 10: 41 din 41. **Neverificate:** `arm64`, HTTP/3, trafic prin Cloudflare real;

- Rocky 10 cu SELinux în Enforcing (mașină virtuală, kernelul din Rocky, instalatorul complet, apoi actualizare și repornire): PHP, WordPress, Laravel prin Composer, static, Python, Rust, Node.js și container Docker, cron, SFTP, backup și restaurare, e-mail prin 465 și IMAP, filtrul web 41 din 41;

**Neverificat încă** (necesită un VPS, nu se poate în containerul de test): repornirea reală a serverului din panel, emiterea reală de certificate și apelurile reale la Cloudflare (testate cu un server Cloudflare simulat), backup real pe S3 și Google Drive, livrarea e-mailului spre Internet (reputație IP, PTR); protecția pe kernelul și sshd-ul din Rocky (testată pe Ubuntu 26.04).
