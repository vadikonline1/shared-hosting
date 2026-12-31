package term

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"

	"github.com/vadikonline1/shared-hosting/internal/siteusers"
	"golang.org/x/sys/unix"

	"github.com/vadikonline1/shared-hosting/internal/phpext"
)

// Hidden are covered with an empty tmpfs inside a session: the panel's
// data and configuration, other mail and backups, temporary directories
// and logs. /home is covered too, with only the site's directory put back.
var Hidden = []string{
	"/root", "/tmp", "/var/tmp", "/dev/shm", "/var/log", "/var/backups",
	"/etc/hpanel", "/var/lib/hpanel", "/var/lib/hpanel-state", "/srv/hpanel",
	"/var/lib/hpanel-mail", "/var/vmail", "/var/lib/hpwebmail", "/var/lib/hppma", "/var/lib/hppgadmin", "/var/lib/hpapps",
	"/run/hpanel-term", "/usr/local/lsws/conf", "/usr/local/lsws/admin",
}

// ChildMain runs inside the new namespaces as root (PID 1): it builds the
// session's view of the file system, drops to the site user and runs the
// shell, or script when there is one. It never returns on success.
func ChildMain(root, domain, name, script string) error {
	if os.Getpid() != 1 {
		return errors.New("term-child rulează doar din hpanel-term")
	}
	if !siteusers.ValidUser(name) {
		return errors.New("utilizator invalid")
	}
	if err := (Request{Domain: domain, Slug: "x"}).Validate(); err != nil {
		return err
	}
	u, err := user.Lookup(name)
	if err != nil {
		return err
	}
	if filepath.Clean(u.HomeDir) != filepath.Join(root, domain) {
		return errors.New("utilizatorul nu aparține site-ului")
	}
	uid, gid, err := ids(u)
	if err != nil {
		return err
	}
	home := filepath.Join(root, domain)
	fd, err := syscall.Open(home, unix.O_PATH|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	// Nothing done here may leak to the host.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("mount private: %w", err)
	}
	if err := tmpfs(root); err != nil {
		return err
	}
	if err := os.Mkdir(home, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("/proc/self/fd/"+strconv.Itoa(fd), home, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind %s: %w", home, err)
	}
	syscall.Close(fd)
	for _, p := range Hidden {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			if err := tmpfs(p); err != nil {
				return err
			}
		}
	}
	if err := syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	_ = unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: 512, Max: 512})
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	if err := syscall.Setuid(uid); err != nil {
		return err
	}
	if syscall.Geteuid() == 0 || syscall.Getuid() == 0 {
		return errors.New("nu am putut renunța la root")
	}
	if err := os.Chdir(home); err != nil {
		return err
	}
	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}
	path := "/usr/local/bin:/usr/bin:/bin"
	// The site's own PHP, with its extensions and php.ini values.
	php, phpIni := phpext.ForUser(name)
	if php == "" {
		php = newestPHP()
	}
	if php != "" {
		path = php + ":" + path
	}
	// A Python site's own environment first, so "python" and "pip" are its.
	venv := filepath.Join(home, "venv")
	if fi, err := os.Stat(filepath.Join(venv, "bin", "python")); err == nil && fi.Mode().IsRegular() {
		path = filepath.Join(venv, "bin") + ":" + path
	}
	// The compiler for a Rust site, with the panel's build directory.
	var rust []string
	if _, err := os.Stat(filepath.Join(home, "app", "Cargo.toml")); err == nil {
		path = "/opt/hpanel/rust/current/bin:" + path
		rust = []string{"CARGO_TARGET_DIR=" + filepath.Join(home, "build")}
	}
	env := []string{"HOME=" + home, "USER=" + name, "LOGNAME=" + name, "SHELL=" + shell, "PATH=" + path,
		"TERM=xterm-256color", "LANG=C.UTF-8", "TMPDIR=" + filepath.Join(home, "tmp"),
		"PS1=" + name + "@" + domain + ":\\w\\$ "}
	env = append(env, rust...)
	if phpIni != "" {
		env = append(env, "PHP_INI_SCAN_DIR="+phpIni)
	}
	if script != "" {
		args := []string{shell, "--norc", "--noprofile", "-c", script}
		if argc(shell) == 1 {
			args = []string{shell, "-c", script}
		}
		return syscall.Exec(shell, args, env)
	}
	return syscall.Exec(shell, []string{"-" + filepath.Base(shell), "--norc", "--noprofile"}[:argc(shell)], env)
}

func argc(shell string) int {
	if filepath.Base(shell) == "bash" {
		return 3 // no rc files: PS1 from the environment
	}
	return 1
}

func tmpfs(p string) error {
	if err := syscall.Mount("tmpfs", p, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=0755,size=16m"); err != nil {
		return fmt.Errorf("tmpfs %s: %w", p, err)
	}
	return nil
}

// newestPHP is the bin directory of the newest lsphp, so "php" works.
func newestPHP() string {
	dirs, _ := filepath.Glob("/usr/local/lsws/lsphp*/bin")
	sort.Strings(dirs)
	if len(dirs) == 0 {
		return ""
	}
	return dirs[len(dirs)-1]
}
