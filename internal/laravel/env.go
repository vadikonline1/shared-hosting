package laravel

import (
	"crypto/rand"
	"encoding/base64"
	"regexp"
	"strings"
)

// Env is a .env file, kept line by line so that comments and order stay.
type Env struct{ lines []string }

func ParseEnv(src string) *Env {
	src = strings.ReplaceAll(strings.TrimPrefix(src, "\ufeff"), "\r\n", "\n")
	return &Env{strings.Split(strings.TrimRight(src, "\n"), "\n")}
}

var envLineRe = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=(.*)$`)

// at is the line that sets a key: the first one, as phpdotenv keeps it.
func (e *Env) at(key string) (int, string) {
	for i, l := range e.lines {
		if m := envLineRe.FindStringSubmatch(l); m != nil && m[1] == key {
			return i, m[2]
		}
	}
	return -1, ""
}

// Has reports whether the file sets the key, also to nothing.
func (e *Env) Has(key string) bool { i, _ := e.at(key); return i >= 0 }

// Get returns a key's value, without its quotes and comment. ${OTHER} is
// left as it is.
func (e *Env) Get(key string) string {
	_, v := e.at(key)
	v = strings.TrimSpace(v)
	switch {
	case v == "":
		return ""
	case v[0] == '\'':
		if i := strings.IndexByte(v[1:], '\''); i >= 0 {
			return v[1 : i+1]
		}
		return v[1:]
	case v[0] == '"':
		var b strings.Builder
		for i := 1; i < len(v) && v[i] != '"'; i++ {
			if v[i] == '\\' && i+1 < len(v) {
				i++
				if !strings.ContainsRune(`"\$`, rune(v[i])) {
					b.WriteByte('\\')
				}
			}
			b.WriteByte(v[i])
		}
		return b.String()
	case v[0] == '#':
		return ""
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

var plainRe = regexp.MustCompile(`^[A-Za-z0-9_./:@+=,-]*$`)

func quoteEnv(v string) string {
	if plainRe.MatchString(v) {
		return v
	}
	v = strings.NewReplacer("\n", " ", "\r", " ").Replace(v)
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(v) + `"`
}

// Set changes a key in place. A key that is only in a comment, as in
// Laravel's "# DB_HOST=127.0.0.1", takes that line; a new one goes at the end.
func (e *Env) Set(key, value string) {
	line := key + "=" + quoteEnv(value)
	if i, _ := e.at(key); i >= 0 {
		e.lines[i] = line
		return
	}
	for i, l := range e.lines {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), "#"); ok && strings.HasPrefix(strings.TrimSpace(rest), key+"=") {
			e.lines[i] = line
			return
		}
	}
	e.lines = append(e.lines, line)
}

func (e *Env) String() string { return strings.TrimLeft(strings.Join(e.lines, "\n"), "\n") + "\n" }

func truthy(v string) bool {
	switch strings.ToLower(v) {
	case "true", "(true)", "1", "on", "yes":
		return true
	}
	return false
}

// DB is the database that a .env names.
type DB struct {
	Driver, Host, Name, User, Password string
}

// DB reads the database settings ("" Driver = the file has none).
func (e *Env) DB() DB {
	return DB{Driver: strings.ToLower(e.Get("DB_CONNECTION")), Host: e.Get("DB_HOST"), Name: e.Get("DB_DATABASE"),
		User: e.Get("DB_USERNAME"), Password: e.Get("DB_PASSWORD")}
}

// MySQL reports whether it is a MySQL or MariaDB database.
func (d DB) MySQL() bool { return d.Driver == "mysql" || d.Driver == "mariadb" }

// Local reports whether the database is on this server.
func (d DB) Local() bool {
	switch d.Host {
	case "", "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// SetDB writes a MariaDB account; host is as PHP's mysqli takes it:
// "localhost:/path/to.sock", "host:port" or "host".
func (e *Env) SetDB(name, user, password, host string) {
	if !e.DB().MySQL() {
		e.Set("DB_CONNECTION", "mysql")
	}
	h, rest, _ := strings.Cut(host, ":")
	if h == "" {
		h = "localhost"
	}
	port, sock := "3306", ""
	if strings.HasPrefix(rest, "/") {
		sock = rest
	} else if rest != "" {
		port = rest
	}
	e.Set("DB_HOST", h)
	e.Set("DB_PORT", port)
	e.Set("DB_DATABASE", name)
	e.Set("DB_USERNAME", user)
	e.Set("DB_PASSWORD", password)
	if sock != "" || e.Has("DB_SOCKET") {
		e.Set("DB_SOCKET", sock)
	}
	for _, k := range []string{"DB_URL", "DATABASE_URL"} { // they come before the rest
		if e.Has(k) {
			e.Set(k, "")
		}
	}
}

// NewKey is a value for APP_KEY, as "artisan key:generate" makes it.
func NewKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(b)
}

// DropRemoteServices replaces the cache, sessions and queue kept in a Redis
// or Memcached of the old server, which is not here. It returns the changed
// keys.
func (e *Env) DropRemoteServices() []string {
	var out []string
	for _, x := range [][2]string{{"CACHE_STORE", "file"}, {"CACHE_DRIVER", "file"}, {"SESSION_DRIVER", "file"}, {"QUEUE_CONNECTION", "sync"}} {
		host := DB{Host: e.Get("REDIS_HOST")}
		switch v := strings.ToLower(e.Get(x[0])); {
		case v == "redis" && host.Local(), v == "memcached":
			e.Set(x[0], x[1])
			out = append(out, x[0])
		}
	}
	return out
}
