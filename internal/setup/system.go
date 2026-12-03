package setup

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// System is everything setup does to the machine besides writing files. Tests
// replace it with a fake.
type System interface {
	// Run runs a command and returns its combined output.
	Run(stdin string, name string, args ...string) (string, error)
	// Account returns a system user, or ok=false if it does not exist.
	Account(name string) (acct Account, ok bool, err error)
	// Chown changes the owner of a path.
	Chown(path string, uid, gid int) error
}

// Account is a line of the passwd database.
type Account struct {
	Name, Home, Shell string
	UID, GID          int
	Group             string
}

// OS is the real system.
type OS struct{}

// Run implements System.
func (OS) Run(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// Account implements System using getent, so NSS sources are honoured.
func (o OS) Account(name string) (Account, bool, error) {
	out, err := exec.Command("getent", "passwd", name).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 2 {
		return Account{}, false, nil
	}
	if err != nil {
		return Account{}, false, fmt.Errorf("getent passwd %s: %w", name, err)
	}
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(f) != 7 {
		return Account{}, false, fmt.Errorf("unexpected passwd entry for %s", name)
	}
	uid, _ := strconv.Atoi(f[2])
	gid, _ := strconv.Atoi(f[3])
	a := Account{Name: f[0], UID: uid, GID: gid, Home: f[5], Shell: f[6], Group: f[0]}
	if g, err := exec.Command("getent", "group", f[3]).Output(); err == nil {
		if name, _, ok := strings.Cut(string(g), ":"); ok {
			a.Group = name
		}
	}
	return a, true, nil
}

// Chown implements System.
func (OS) Chown(path string, uid, gid int) error { return os.Chown(path, uid, gid) }

// writeFile writes a file atomically with the given mode and owner.
func writeFile(sys System, path string, data []byte, mode os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if uid >= 0 {
		if err := sys.Chown(tmp.Name(), uid, gid); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), path)
}
