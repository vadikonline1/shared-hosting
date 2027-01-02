package dbm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"

	"github.com/go-sql-driver/mysql"

	"github.com/vadikonline1/shared-hosting/internal/sqldump"
	"github.com/vadikonline1/shared-hosting/internal/sqlite2my"
)

// Dumper runs mariadb-dump with the panel's MariaDB account. The password
// travels in MYSQL_PWD (child environment), not on the command line.
type Dumper struct {
	DSN string
	// Tool makes the account that imports use: it reaches one database only.
	Tool Tooler
}

func (d *Dumper) args() ([]string, []string, error) {
	cfg, err := mysql.ParseDSN(d.DSN)
	if err != nil {
		return nil, nil, err
	}
	args := []string{"--user=" + cfg.User}
	switch cfg.Net {
	case "unix":
		args = append(args, "--socket="+cfg.Addr)
	default:
		host, port, err := net.SplitHostPort(cfg.Addr)
		if err != nil {
			host, port = cfg.Addr, "3306"
		}
		args = append(args, "--host="+host, "--port="+port, "--protocol=TCP")
	}
	env := append(os.Environ(), "MYSQL_PWD="+cfg.Passwd)
	return args, env, nil
}

func bin(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return names[0]
}

// Dump writes a consistent SQL dump of one database to path.
func (d *Dumper) Dump(ctx context.Context, name, path string) error {
	if _, err := quote(name); err != nil {
		return err
	}
	args, env, err := d.args()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	cmd := exec.CommandContext(ctx, bin("mariadb-dump", "mysqldump"), append(args,
		"--single-transaction", "--quick", "--routines", "--triggers", "--events", "--default-character-set=utf8mb4", name)...)
	var stderr bytes.Buffer
	cmd.Env, cmd.Stdout, cmd.Stderr = env, f, &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("mariadb-dump %s: %v: %s", name, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return f.Sync()
}

// Import loads SQL from r into a database, with the database's tool account
// and through the driver: the file comes from the site and is not trusted.
func (d *Dumper) Import(ctx context.Context, name string, r io.Reader) error {
	pass := toolPassword()
	if err := d.Tool.EnsureTool(ctx, name, name, pass); err != nil {
		return err
	}
	db, err := OpenAs(d.DSN, name, ToolUser(name), pass)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := sqldump.Import(ctx, db, r); err != nil {
		return fmt.Errorf("import %s: %w", name, err)
	}
	return nil
}

// ImportSQLite copies the tables of a SQLite file into a database, with the
// same account as Import. path is a copy that only the panel can write.
func (d *Dumper) ImportSQLite(ctx context.Context, name, path string) (sqlite2my.Result, error) {
	var none sqlite2my.Result
	src, err := sqlite2my.Open(ctx, path)
	if err != nil {
		return none, err
	}
	defer src.Close()
	pass := toolPassword()
	if err := d.Tool.EnsureTool(ctx, name, name, pass); err != nil {
		return none, err
	}
	db, err := OpenAs(d.DSN, name, ToolUser(name), pass)
	if err != nil {
		return none, err
	}
	defer db.Close()
	return sqlite2my.Copy(ctx, src, db)
}

func toolPassword() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
