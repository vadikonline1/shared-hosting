package ols

import (
	"bytes"
	_ "embed"
	"html/template"
	"strconv"
)

// errorPage replaces the server's own page for one status. Applications
// (WordPress, Laravel, anything behind a proxy) keep answering with theirs.
type errorPage struct {
	Code        int
	Title, Text string
	Art         string // what stands for the middle digit; "" = the digit
	Retry       bool   // offers the same address again instead of the first page
}

func (p errorPage) First() string  { return strconv.Itoa(p.Code)[:1] }
func (p errorPage) Middle() string { return strconv.Itoa(p.Code)[1:2] }
func (p errorPage) Last() string   { return strconv.Itoa(p.Code)[2:] }

var errorPages = []errorPage{
	{403, "Acces interzis", "Nu ai permisiunea să deschizi această pagină.", "lock", false},
	{404, "Pagina nu a fost găsită", "Adresa nu există sau pagina a fost mutată.", "glass", false},
	{413, "Fișierul este prea mare", "Alege un fișier mai mic și încearcă din nou.", "", false},
	{500, "Ceva nu a mers bine", "Site-ul a întâmpinat o eroare. Încearcă din nou peste câteva minute.", "gears", true},
	{502, "Site-ul nu răspunde corect", "Încearcă din nou peste câteva minute.", "plug", true},
	{503, "Site-ul nu răspunde acum", "Încearcă din nou peste câteva minute.", "plug", true},
	{504, "Site-ul răspunde prea greu", "Încearcă din nou peste câteva minute.", "plug", true},
}

// The server refuses malformed requests, and addresses that are too long,
// before it knows the site: those keep its own page.

const errorURL = "/_hpanel-error/"

// errorConf goes into the vhost of every site. Proxy contexts do not take the
// pages over from the vhost and need errorList of their own.
const errorConf = `{{if .R.SuspendedDir}}
context ` + errorURL + ` {
  location                {{.R.SuspendedDir}}/error/
  allowBrowse             1
}
{{end}}` + errorList

const errorList = `{{if .R.SuspendedDir}}{{range errorPages}}
errorpage {{.Code}} {
  url                     ` + errorURL + `{{.Code}}.html
}
{{end}}{{end}}`

// errorPass lets the page itself through the rules that refused the request.
const errorPass = `
RewriteRule ^` + errorURL + `[0-9]+\.html$ - [L]`

//go:embed error.html
var errorHTML string

var errorTpl = template.Must(template.New("error").Parse(errorHTML))

func (p errorPage) HTML() (string, error) {
	var b bytes.Buffer
	err := errorTpl.Execute(&b, p)
	return b.String(), err
}
