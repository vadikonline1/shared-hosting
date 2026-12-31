# OWASP CRS

Regulile din `rules/` sunt copiate neschimbate din proiectele de mai jos (licența Apache 2.0, `LICENSE`):

- [OWASP CRS](https://github.com/coreruleset/coreruleset) **4.25.3** (ramura LTS): fișierele `REQUEST-*.conf` și `*.data` pe care le folosesc. Regulile pentru răspunsuri lipsesc, pentru că panelul nu verifică paginile trimise.
- [wordpress-rule-exclusions-plugin](https://github.com/coreruleset/wordpress-rule-exclusions-plugin) **1.2.0**: `WORDPRESS-EXCLUSIONS.conf`.

`internal/waf` le prelucrează la scriere: scoate comentariile și nivelurile de strictețe 2-4, pe care panelul nu le folosește.

Actualizare: descarcă arhiva versiunii noi, copiază aceleași fișiere, schimbă versiunile aici și în `waf.Version`, apoi rulează `go test ./internal/waf` și testul din `deploy/dev/waf-test.sh`.
