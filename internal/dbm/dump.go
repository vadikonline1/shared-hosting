package dbm

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"

	"github.com/go-sql-driver/mysql"
)

// Dumper runs mariadb-dump / mariadb with the panel's MariaDB account. The
// password travels in MYSQL_PWD (child environment), not on the command line.
type Dumper struct{ DSN string }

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

// Import loads SQL from r into a database.
func (d *Dumper) Import(ctx context.Context, name string, r io.Reader) error {
	if _, err := quote(name); err != nil {
		return err
	}
	args, env, err := d.args()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin("mariadb", "mysql"), append(args, name)...)
	cmd.Env, cmd.Stdin = env, r
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("import %s: %v %s", name, err, out)
	}
	return nil
}
