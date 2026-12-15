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
| Web server | OpenLiteSpeed | Cerut; LSAPI rapid pentru PHP, `.htaccess` compatibil |
| PHP | `lsphpXX` cel mai nou din repo-ul LiteSpeed | Detectat automat la instalare, nu e scris în cod |
| Baze de date | MariaDB | Standard în hosting |
| SSL | acme.sh + Let's Encrypt (HTTP-01; DNS-01 Cloudflare în etapa 2) | Rulează ca utilizatorul panelului, inclusiv reînnoirea din crontab-ul lui |
| E-mail | Exim local (`127.0.0.1:25`) | Notificări panel și `mail()` din PHP; căsuțe poștale în etapa 4 |
| UI | HTML randat pe server (`html/template`), fără JS obligatoriu | Suprafață de atac mică, CSP strict (`default-src 'self'`) |

## Utilizatori și permisiuni

| Utilizator | Ce rulează | Poate | Nu poate |
|---|---|---|---|
| `root` | `install.sh` (o dată); masterul OLS (ca să deschidă portul 443) ; unitatea fixă `hpanel-ols-reload.service` | tot | — |
| `hpanel` | procesul panelului, acme.sh, cron-ul de reînnoire SSL | să scrie în `/var/lib/hpanel`, `/home/hpsites`, `/srv/hpanel`, `/usr/local/lsws/conf/hpanel`; să creeze baze MariaDB | sudo, setuid, capabilități (`NoNewPrivileges`, `CapabilityBoundingSet=` gol), să scrie în restul sistemului (`ProtectSystem=strict`) |
| `hpsites` | workerii OLS și procesele PHP ale site-urilor | să citească/scrie fișierele site-urilor | să citească datele panelului (`/var/lib/hpanel` e 0700, `/etc/hpanel` e root:hpanel 0640) |

`hpanel` e membru al grupului `hpsites`, invers nu. Directoarele site-urilor sunt `hpanel:hpsites` cu bitul setgid, deci tot ce creează panelul sau PHP rămâne în grupul `hpsites` și poate fi gestionat de ambele părți.

### Singurul punct unde e nevoie de root după instalare: reload OLS

OLS trebuie repornit grațios după fiecare schimbare de configurație, iar `lswsctrl restart` cere root. Varianta aleasă **nu folosește sudo**:

- panelul scrie un timestamp în `/var/lib/hpanel/run/ols-reload` (fișier al lui);
- `hpanel-ols-reload.path` (unitate systemd instalată de root) observă modificarea;
- systemd pornește `hpanel-ols-reload.service`, care rulează **exact** `lswsctrl restart`.

Panelul nu poate trimite argumente, comenzi sau căi. Poate doar cere „reîncarcă”. Limită: maxim 20 de reload-uri pe minut.

**Alternative respinse:** o regulă sudoers (`hpanel ALL=(root) NOPASSWD: lswsctrl restart`) ar funcționa, dar ar lăsa `sudo` disponibil pentru utilizatorul panelului și ar intra în conflict cu `NoNewPrivileges`. Rularea OLS complet ca `hpanel` (cu `CAP_NET_BIND_SERVICE`) ar elimina și unitatea de reload, dar atunci PHP-ul site-urilor ar rula ca `hpanel` și ar putea citi baza panelului.

### Ce controlează `hpanel` în configurația OLS

`httpd_config.conf` rămâne al lui root. Instalatorul adaugă o singură linie, `include /usr/local/lsws/conf/hpanel/main.conf`, iar panelul generează doar acel fișier și `vhosts/*.conf`, din șabloane fixe (`internal/ols`). Toate valorile din șabloane (domenii, căi, slug-uri) trec prin validare strictă (`internal/validate`), deci nu pot injecta directive.

**Risc rămas, de știut:** cine compromite utilizatorul `hpanel` poate scrie configurație OLS arbitrară în fișierul inclus. Masterul OLS citește acel fișier ca root. Workerii și PHP rulează însă ca `hpsites`, nu ca root, deci nu e echivalent cu root direct, dar e cea mai sensibilă suprafață și trebuie tratată ca atare (vezi etapa 5: validarea config-ului de un helper root înainte de reload).

## Izolarea între site-uri: compromisul ales pentru etapa 1

Izolarea completă, cu câte un utilizator Linux per site (ca în cPanel), cere `useradd`, adică root, la fiecare site nou. Asta contrazice regula 1.

**Etapa 1** rulează toate site-urile ca `hpsites` și le separă prin `open_basedir`, `upload_tmp_dir`, `session.save_path` și `sys_temp_dir` per site (forțate cu `php_admin_value`, deci nu pot fi schimbate din `.htaccess` sau `ini_set`) și prin `restrained 1` în OLS. E suficient pentru site-urile tale. **Nu e suficient pentru clienți care nu au încredere unul în altul**: un proces PHP poate citi fișierele altui site prin `exec()`/`proc_open()` dacă nu sunt dezactivate.

**Opțiunea pentru mai târziu (etapa 5, opțională):** un helper root minim (`hpanel-priv`) declanșat tot printr-o unitate `.path`, care acceptă doar `useradd`/`userdel` pentru nume care respectă un regex strict, cu prefix fix (`hp_`). Panelul tot nu ar avea root; ar avea o „cerere” foarte îngustă, auditată. Decizia îți aparține când ajungem acolo.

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
- Firewall: doar 22, 80, 443. Consola WebAdmin OLS (7080) rămâne închisă.

## SSL

- acme.sh e instalat în `/var/lib/hpanel/acme` și rulează ca `hpanel`.
- Provocarea HTTP-01 e servită din `/srv/hpanel/acme/.well-known/acme-challenge/`, mapat pe **toate** vhost-urile, deci funcționează și pentru `panel.<domeniu>`.
- Un certificat per site acoperă `domeniu`, `www`, plus `panel` și `admin` dacă aliasul e activ.
- Reînnoirea: cron-ul lui `hpanel` (pus de acme.sh). După reînnoire acme.sh rulează `hpanel reload`, care declanșează unitatea de reload.

## Baze de date

Instalatorul creează contul MariaDB `hpanel@localhost` cu `ALL PRIVILEGES ... WITH GRANT OPTION`. E superuser **doar în MariaDB**: nu are acces la fișiere sau la sistem (fără privilegiul `FILE` ar fi și mai strict; vezi etapa 5). Bazele unui site se numesc `<slug>_<nume>`, cu un utilizator cu același nume și parolă generată, afișată o singură dată și nesalvată.

## E-mail

Exim e configurat ca server local: ascultă doar pe `127.0.0.1`/`::1`, livrează direct. Îl folosesc notificările panelului (`internal/notify`) și `mail()` din PHP (prin `/usr/sbin/sendmail`). Pentru căsuțe poștale reale (IMAP, DKIM, SPF, DMARC, antispam) vezi etapa 4.

## Structura codului

```
cmd/hpanel/            CLI: serve | admin | apply | reload
internal/config        /etc/hpanel/config.json
internal/store         SQLite: admini, sesiuni, site-uri, baze
internal/auth          bcrypt, sesiuni (token hash-uit în DB), CSRF, rate limit login
internal/validate      domenii, identificatori SQL, slug-uri
internal/ols           randare vhost + main.conf, cerere reload
internal/sites         ciclul de viață al unui site (creare, SSL, baze, ștergere)
internal/dbm           MariaDB
internal/ssl           acme.sh
internal/files         file manager prin os.Root (nu poate ieși din directorul site-ului)
internal/notify        e-mail prin Exim local
internal/web           handlere HTTP + șabloane
install/               install.sh + unități systemd
```

## Securitatea panelului (ce e deja în etapa 1)

- Login cu bcrypt (cost 12), blocare după 5 încercări greșite / 10 min per IP.
- Cookie de sesiune `HttpOnly`, `Secure`, `SameSite=Strict`; în DB se ține doar hash-ul tokenului.
- CSRF pe fiecare POST. Mesajele după acțiuni circulă printr-un cookie de o singură folosință, nu prin URL.
- Header-e: CSP strict, `X-Frame-Options: DENY`, HSTS, `nosniff`.
- File manager-ul folosește `os.Root`: `..`, căi absolute și symlink-uri spre afara site-ului sunt refuzate. `chmod` nu poate seta setuid/setgid/sticky.
- Ștergerea unui site cere tastarea domeniului.

## Ce trebuie verificat pe un server real

Codul are teste automate (validare, randare OLS, file manager, flux complet în UI cu MariaDB și ACME simulate), dar nu a fost încă rulat pe un server cu OLS real. La primul test pe un VPS curat trebuie confirmate:

- că `include` în `httpd_config.conf` acceptă blocurile `listener` și `virtualhost` generate;
- că directiva `umask 002` din `extprocessor` e acceptată (altfel fișierele create de PHP nu vor fi scriibile de panel);
- că OLS citește cheile din `/usr/local/lsws/conf/hpanel/ssl` (0700 hpanel) când pornește masterul ca root;
- schimbarea `user/group` din `httpd_config.conf` în `hpsites`.
