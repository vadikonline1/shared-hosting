package web

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

// mailOpenTpl hands the temporary password over to the webmail, which has
// another address than the panel. In the body of a POST it stays out of logs
// and of the browser's history.
var mailOpenTpl = template.Must(template.New("mailopen").Parse(`<!doctype html>
<html lang="ro">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{{.Address}} · Webmail</title>
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<script src="/static/autosubmit.js" defer></script>
</head>
<body>
<form method="post" action="{{.Webmail}}hpanel-open.php" data-autosubmit>
<input type="hidden" name="email" value="{{.Address}}">
<input type="hidden" name="pass" value="{{.Password}}">
<p>Se deschide {{.Address}}… <button>Continuă</button></p>
</form>
</body>
</html>
`))

// openMailbox answers with a page that signs the browser in to the webmail.
// On an error nothing was written yet.
func (s *Server) openMailbox(w http.ResponseWriter, site *store.Site, id int64) error {
	addr, pw, err := s.Sites.OpenMailbox(site.ID, id)
	if err != nil {
		return err
	}
	webmail := s.Sites.MailClient(site).Webmail
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action "+strings.TrimSuffix(webmail, "/")+"; base-uri 'none'")
	return mailOpenTpl.Execute(w, map[string]string{"Address": addr, "Password": pw, "Webmail": webmail})
}
