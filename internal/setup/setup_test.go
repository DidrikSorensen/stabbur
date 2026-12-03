package setup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DidrikSorensen/stabbur/internal/config"
	"github.com/DidrikSorensen/stabbur/internal/testkeys"
)

// fakeSystem records commands and simulates the few the wizard depends on.
type fakeSystem struct {
	accounts  map[string]Account
	cmds      []string
	stdin     map[string]string
	allow     string // AllowUsers reported by sshd -T before the drop-in exists
	dropIn    string
	sshdTFail bool
	timerUp   bool
	dataDir   string
}

func (f *fakeSystem) Run(stdin, name string, args ...string) (string, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.cmds = append(f.cmds, line)
	if stdin != "" {
		f.stdin[line] = stdin
	}
	switch {
	case line == "hostname -f":
		return "srv1.example.com\n", nil
	case strings.HasPrefix(line, "sshd -T"):
		out := "port 22\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n"
		if f.allow != "" {
			out += "allowusers " + f.allow + "\n"
		}
		if data, err := os.ReadFile(f.dropIn); err == nil && strings.Contains(string(data), "AllowUsers git") {
			out += "allowusers git\n"
		}
		return out, nil
	case line == "sshd -t":
		if f.sshdTFail {
			return "line 3: Bad configuration option", errors.New("exit 255")
		}
		return "", nil
	case line == "systemctl is-active --quiet ssh":
		return "", nil
	case line == "systemctl is-active --quiet stabbur-backup.timer":
		if f.timerUp {
			return "", nil
		}
		return "", errors.New("inactive")
	case line == "systemctl enable --now stabbur-backup.timer":
		f.timerUp = true
	case strings.HasPrefix(line, "useradd "):
		f.accounts["git"] = Account{Name: "git", Home: f.dataDir, Shell: "/bin/sh", UID: os.Getuid(), GID: os.Getgid(), Group: "git"}
	case strings.HasPrefix(line, "passwd --status"):
		return "git L 2026-12-03 0 99999 7 -1\n", nil
	case strings.HasPrefix(line, "runuser ") && strings.Contains(line, " init --admin "):
		os.MkdirAll(filepath.Join(f.dataDir, "users"), 0o750)
		os.WriteFile(filepath.Join(f.dataDir, "users", "didrik.keys"), []byte(stdin), 0o640)
		return "created admin didrik\n", nil
	case strings.HasPrefix(line, "runuser ") && strings.HasSuffix(line, " backup"):
		return "uploaded s3://my-backups/srv1/stabbur-x.tar.gz\n", nil
	}
	return "", nil
}

func (f *fakeSystem) Account(name string) (Account, bool, error) {
	a, ok := f.accounts[name]
	return a, ok, nil
}

func (f *fakeSystem) Chown(string, int, int) error { return nil }

type env struct {
	t     *testing.T
	dir   string
	paths Paths
	self  string
	sys   *fakeSystem
	out   bytes.Buffer
}

func newEnv(t *testing.T) *env {
	t.Setenv("SUDO_USER", "")
	dir := t.TempDir()
	e := &env{t: t, dir: dir, paths: Paths{
		Config:      filepath.Join(dir, "etc/stabbur/stabbur.conf"),
		Credentials: filepath.Join(dir, "etc/stabbur/backup.env"),
		Bin:         filepath.Join(dir, "usr/local/bin/stabbur"),
		SSHDDropIn:  filepath.Join(dir, "etc/ssh/sshd_config.d/60-stabbur.conf"),
		SystemdDir:  filepath.Join(dir, "etc/systemd/system"),
	}}
	e.self = filepath.Join(dir, "build/stabbur")
	os.MkdirAll(filepath.Dir(e.self), 0o755)
	os.WriteFile(e.self, []byte("#!binary v2"), 0o755)
	e.sys = &fakeSystem{accounts: map[string]Account{}, stdin: map[string]string{}, allow: "didrik",
		dropIn: e.paths.SSHDDropIn, dataDir: filepath.Join(dir, "var/lib/stabbur")}
	return e
}

func (e *env) run(answers ...string) error {
	e.out.Reset()
	e.sys.cmds = nil
	ui := NewUI(strings.NewReader(strings.Join(answers, "\n")+"\n"), &e.out)
	return Run(ui, e.sys, Options{Paths: e.paths, Self: e.self,
		TestUpload: func(b config.Backup, c config.Credentials) (string, error) {
			if c.KeyID != "AKIAX" {
				return "", errors.New("bad key")
			}
			return b.Prefix + "/stabbur-setup-test.txt", nil
		}})
}

func (e *env) ran(prefix string) bool {
	for _, c := range e.sys.cmds {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFreshInstallWithOtherS3(t *testing.T) {
	e := newEnv(t)
	key := testkeys.Ed25519("didrik@laptop")
	err := e.run(
		"y",           // install binary
		"",            // host (default from hostname -f)
		"",            // port
		"",            // system user
		e.sys.dataDir, // data dir
		"y",           // create user
		"y",           // write config
		"1",           // create the first admin now
		"didrik",      // admin name
		key,           // paste key
		"y",           // create admin
		"y",           // install sshd drop-in
		"3",           // other S3
		"https://s3.example.com",
		"",            // region
		"my-backups",  // bucket
		"",            // path style (yes)
		"",            // prefix (short host name)
		"AKIAX",       // key id
		"secretvalue", // secret
		"y",           // write config with backup
		"y",           // install timer
		"y",           // run backup now
	)
	if err != nil {
		t.Fatalf("%v\n%s", err, e.out.String())
	}
	if read(t, e.paths.Bin) != "#!binary v2" {
		t.Fatal("binary not installed")
	}
	cfg, err := config.Load(e.paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "srv1.example.com" || cfg.DataDir != e.sys.dataDir || cfg.AuthorizedKeys != filepath.Join(e.sys.dataDir, ".ssh/authorized_keys") ||
		cfg.Backup.Bucket != "my-backups" || cfg.Backup.Endpoint != "https://s3.example.com" || !cfg.Backup.PathStyle ||
		cfg.Backup.Credentials != e.paths.Credentials {
		t.Fatalf("config: %+v", cfg)
	}
	if c, err := config.ReadCredentials(e.paths.Credentials); err != nil || c.Secret != "secretvalue" {
		t.Fatalf("credentials %+v %v", c, err)
	}
	if fi, _ := os.Stat(e.paths.Credentials); fi.Mode().Perm() != 0o640 {
		t.Fatalf("credentials mode %v", fi.Mode())
	}
	if strings.Contains(e.out.String(), "secretvalue") {
		t.Fatal("secret echoed in output")
	}
	if !e.ran("useradd --system --user-group --home-dir " + e.sys.dataDir + " --no-create-home --shell /bin/sh git") {
		t.Fatalf("useradd not run: %v", e.sys.cmds)
	}
	initCmd := "runuser -u git -- " + e.paths.Bin + " --config " + e.paths.Config + " init --admin didrik"
	if e.sys.stdin[initCmd] != key+"\n" && !strings.HasPrefix(e.sys.stdin[initCmd], strings.Join(strings.Fields(key)[:2], " ")) {
		t.Fatalf("init stdin = %q", e.sys.stdin[initCmd])
	}
	drop := read(t, e.paths.SSHDDropIn)
	if !strings.Contains(drop, "AllowUsers git\n") || !strings.Contains(drop, "Match User git\n    AcceptEnv GIT_PROTOCOL") {
		t.Fatalf("drop-in:\n%s", drop)
	}
	for _, c := range []string{"sshd -t", "systemctl reload ssh", "systemctl daemon-reload", "systemctl enable --now stabbur-backup.timer"} {
		if !e.ran(c) {
			t.Errorf("did not run %q", c)
		}
	}
	svc := read(t, filepath.Join(e.paths.SystemdDir, "stabbur-backup.service"))
	if !strings.Contains(svc, "User=git\n") || !strings.Contains(svc, "ExecStart="+e.paths.Bin+" --config "+e.paths.Config+" backup") ||
		!strings.Contains(svc, "ReadWritePaths="+e.sys.dataDir) {
		t.Fatalf("service unit:\n%s", svc)
	}
	if !strings.Contains(e.out.String(), "ssh git@srv1.example.com repo create") {
		t.Fatalf("summary missing:\n%s", e.out.String())
	}

	// Running setup again with all defaults changes nothing.
	if err := e.run("", "", "", "", "", "n"); err != nil {
		t.Fatalf("rerun: %v\n%s", err, e.out.String())
	}
	for _, c := range e.sys.cmds {
		if strings.HasPrefix(c, "useradd") || strings.HasPrefix(c, "sshd -t") || strings.HasPrefix(c, "systemctl reload") ||
			strings.HasPrefix(c, "systemctl enable") || strings.Contains(c, " init ") {
			t.Errorf("rerun changed something: %s", c)
		}
	}
	for _, want := range []string{"is up to date", "user(s) already exist", "backups go to s3://my-backups", "timer is installed and running"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("rerun output lacks %q:\n%s", want, e.out.String())
		}
	}
}

func TestNoAllowUsersMeansNoAllowLine(t *testing.T) {
	// Adding "AllowUsers git" when sshd has no AllowUsers would lock everyone
	// else out. It must only be added when an AllowUsers list already exists.
	e := newEnv(t)
	e.sys.allow = ""
	e.sys.accounts["git"] = Account{Name: "git", Home: e.sys.dataDir, Shell: "/bin/sh", UID: os.Getuid(), GID: os.Getgid(), Group: "git"}
	os.MkdirAll(filepath.Join(e.sys.dataDir, "users"), 0o750)
	os.WriteFile(filepath.Join(e.sys.dataDir, "users", "x.keys"), []byte("k"), 0o640)
	if err := e.run("y", "", "", "", e.sys.dataDir, "y", "y", "4"); err != nil {
		t.Fatalf("%v\n%s", err, e.out.String())
	}
	if drop := read(t, e.paths.SSHDDropIn); strings.Contains(drop, "AllowUsers") || !strings.Contains(drop, "Match User git") {
		t.Fatalf("drop-in:\n%s", drop)
	}
	if e.ran("systemctl enable") {
		t.Fatal("timer installed without backup")
	}
}

func TestSSHDRejectedIsRolledBack(t *testing.T) {
	e := newEnv(t)
	e.sys.sshdTFail = true
	e.sys.accounts["git"] = Account{Name: "git", Home: e.sys.dataDir, Shell: "/bin/sh", UID: os.Getuid(), GID: os.Getgid(), Group: "git"}
	os.MkdirAll(filepath.Join(e.sys.dataDir, "users"), 0o750)
	os.WriteFile(filepath.Join(e.sys.dataDir, "users", "x.keys"), []byte("k"), 0o640)
	err := e.run("y", "", "", "", e.sys.dataDir, "y", "y")
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(e.paths.SSHDDropIn); err == nil {
		t.Fatal("rejected drop-in left in place")
	}
	if e.ran("systemctl reload") {
		t.Fatal("sshd reloaded with a rejected configuration")
	}
}

func TestExistingUserWithBadShell(t *testing.T) {
	e := newEnv(t)
	e.sys.accounts["git"] = Account{Name: "git", Home: "/home/git", Shell: "/usr/bin/git-shell", UID: os.Getuid(), GID: os.Getgid(), Group: "git"}
	// Declining the shell change stops setup before anything else happens.
	err := e.run("y", "", "", "", e.sys.dataDir, "n")
	if !errors.Is(err, ErrAborted) {
		t.Fatalf("err = %v", err)
	}
	if e.ran("usermod") {
		t.Fatal("changed shell without consent")
	}
	if _, err := os.Stat(e.paths.Config); err == nil {
		t.Fatal("wrote config after abort")
	}
}

func TestDecliningBinaryInstallAborts(t *testing.T) {
	e := newEnv(t)
	if err := e.run("n"); !errors.Is(err, ErrAborted) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(e.paths.Bin); err == nil {
		t.Fatal("binary installed after no")
	}
}

func TestSkipAdminForRestore(t *testing.T) {
	e := newEnv(t)
	e.sys.accounts["git"] = Account{Name: "git", Home: e.sys.dataDir, Shell: "/bin/sh", UID: os.Getuid(), GID: os.Getgid(), Group: "git"}
	if err := e.run("y", "", "", "", e.sys.dataDir, "y", "2", "y", "4"); err != nil {
		t.Fatalf("%v\n%s", err, e.out.String())
	}
	if e.ran("runuser") {
		t.Fatal("created an admin although restore was chosen")
	}
	if !strings.Contains(e.out.String(), "sudo stabbur restore") {
		t.Fatalf("no restore hint:\n%s", e.out.String())
	}
}
