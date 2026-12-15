# hpanel

Panel de hosting propriu pe OpenLiteSpeed: site-uri PHP/HTML, SSL Let's Encrypt, MariaDB, file manager, panel pe 443 la `panel.<domeniu>`.

Rulează ca root **doar la instalare**. După aceea panelul rulează ca utilizatorul `hpanel`, fără sudo, iar site-urile ca `hpsites`.

- Arhitectură și model de securitate: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Plan pe etape: [docs/ROADMAP.md](docs/ROADMAP.md)

## Instalare (VPS curat, Ubuntu 22.04/24.04 sau Debian 12/13)

```bash
git clone https://github.com/vadikonline1/shared-hosting.git
cd shared-hosting
sudo ./install/install.sh --hostname panel.exemplu.ro --email tu@exemplu.ro
```

DNS-ul pentru `panel.exemplu.ro` trebuie să indice serverul înainte de emiterea certificatului. Instalatorul afișează parola contului `admin` la final.

## Dezvoltare

```bash
go test ./...
go build -o bin/hpanel ./cmd/hpanel
```

Dacă `bin/hpanel` există, instalatorul îl folosește; altfel descarcă Go temporar și compilează.
