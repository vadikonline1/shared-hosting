package web

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/phpext"
	"github.com/vadikonline1/shared-hosting/internal/sites"
)

// sitePHP changes a PHP site's version and disable_functions (admin only:
// disable_functions is a security setting).
func (s *Server) sitePHP(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	disable := r.FormValue("disable_functions")
	if r.FormValue("hardened") == "1" {
		disable = sites.DisableFunctionsHardened
	}
	err := s.Sites.SetPHP(site.ID, r.FormValue("php_version"), disable)
	back(w, r, fmt.Sprintf("/sites/%d#php", site.ID), err, "Setările PHP au fost salvate")
}

// sitePHPSet saves a site's extensions or its php.ini values. The site's
// own client may do it too: the values the panel enforces are refused.
func (s *Server) sitePHPSet(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	var err error
	var msg string
	switch r.PathValue("op") {
	case "extensions":
		err = s.Sites.SetPHPExtensions(site.ID, formList(r, "ext"), r.FormValue("reset") == "1", user(r).IsAdmin())
		msg = "Extensiile PHP au fost salvate și aplicate"
	case "ini":
		err = s.Sites.SetPHPIni(site.ID, iniForm(r))
		msg = "php.ini a fost salvat și aplicat"
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, fmt.Sprintf("/sites/%d#php", site.ID), err, msg)
}

// phpDefaults saves the same for all PHP sites (admin only).
func (s *Server) phpDefaults(w http.ResponseWriter, r *http.Request) {
	var err error
	switch r.PathValue("op") {
	case "extensions":
		err = s.Sites.SetPHPDefaultExtensions(formList(r, "ext"), r.FormValue("reset") == "1")
	case "ini":
		err = s.Sites.SetPHPDefaultIni(iniForm(r))
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, "/settings#php", err, "Valorile implicite PHP au fost salvate și aplicate")
}

func formList(r *http.Request, name string) []string {
	_ = r.ParseForm()
	return r.PostForm[name]
}

// iniForm joins the free text and the common directives, which win.
func iniForm(r *http.Request) string {
	if r.FormValue("reset") == "1" {
		return ""
	}
	var b strings.Builder
	b.WriteString(r.FormValue("extra"))
	b.WriteByte('\n')
	for _, f := range phpext.Fields {
		// A line break would start a directive of its own.
		if v := strings.Join(strings.Fields(r.FormValue(f.Key)), " "); v != "" {
			fmt.Fprintf(&b, "%s = %s\n", f.Key, v)
		}
	}
	return b.String()
}

// phpExtHelp says what an extension is for; the others show only the name.
var phpExtHelp = map[string]string{
	"apcu": "cache în memorie", "bcmath": "calcule cu precizie mare", "bz2": "arhive bzip2", "calendar": "calendare",
	"ctype": "verificarea caracterelor", "curl": "cereri HTTP către alte servere", "dba": "baze de date în fișiere",
	"dom": "documente XML și HTML", "enchant": "corectare ortografică", "exif": "datele din fotografii",
	"ffi": "apelează biblioteci C", "fileinfo": "tipul fișierelor", "ftp": "client FTP", "gd": "imagini",
	"gettext": "traduceri", "gmp": "numere foarte mari", "iconv": "conversia textelor", "igbinary": "serializare compactă",
	"imagick": "imagini, cu ImageMagick", "imap": "citirea căsuțelor de e-mail", "intl": "limbi, date și monede",
	"ioncube": "rulează cod criptat cu ionCube", "ldap": "conturi LDAP și Active Directory", "mailparse": "analiza e-mailurilor",
	"mbstring": "texte cu diacritice", "memcached": "cache Memcached", "msgpack": "serializare MessagePack",
	"mysqli": "MariaDB și MySQL", "mysqlnd": "driverul comun MySQL", "odbc": "baze de date ODBC", "opcache": "cod PHP compilat în memorie",
	"pdo": "baze de date, interfața comună", "pdo_dblib": "Microsoft SQL Server", "pdo_mysql": "MariaDB și MySQL prin PDO",
	"pdo_odbc": "ODBC prin PDO", "pdo_pgsql": "PostgreSQL prin PDO", "pdo_sqlite": "SQLite prin PDO", "pgsql": "PostgreSQL",
	"phar": "arhive PHP", "posix": "informații despre proces", "pspell": "corectare ortografică", "redis": "cache Redis",
	"shmop": "memorie partajată", "simplexml": "citire XML simplă", "snmp": "monitorizarea echipamentelor", "soap": "servicii web SOAP",
	"sockets": "conexiuni de rețea", "sodium": "criptare modernă", "sqlite3": "baze de date SQLite", "sysvmsg": "mesaje între procese",
	"sysvsem": "semafoare între procese", "sysvshm": "memorie între procese", "tidy": "repararea codului HTML",
	"tokenizer": "analiza codului PHP", "xdebug": "depanare; încetinește site-ul", "xml": "citire XML", "xmlreader": "citire XML pe bucăți",
	"xmlwriter": "scriere XML", "xsl": "transformări XSLT", "zip": "arhive ZIP",
}
