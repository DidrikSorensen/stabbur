package main

// End-to-end test: builds the binary, initialises a store and runs real git
// clients against it. Instead of sshd, a small script plays its part: it looks
// up the client's key in the generated authorized_keys and runs the forced
// command from that line with SSH_ORIGINAL_COMMAND set, as sshd would.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DidrikSorensen/stabbur/internal/testkeys"
)

const fakeSSH = `#!/bin/sh
# Called by git as: fake-ssh [options] host command
eval "remote_cmd=\${$#}"
line=$(grep -F " $FAKE_SSH_KEY" "$AK_FILE") || { echo "Permission denied (publickey)." >&2; exit 255; }
forced=$(printf '%s\n' "$line" | sed -n 's/^command="\([^"]*\)".*/\1/p')
SSH_ORIGINAL_COMMAND="$remote_cmd" exec sh -c "$forced"
`

type env struct {
	t    *testing.T
	dir  string
	bin  string
	root string
	ak   string
	ssh  string
	conf string
}

func setupEnv(t *testing.T) *env {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	e := &env{t: t, dir: dir, bin: filepath.Join(dir, "stabbur"), root: filepath.Join(dir, "data"),
		ak: filepath.Join(dir, "home", ".ssh", "authorized_keys"), ssh: filepath.Join(dir, "fake-ssh")}
	if out, err := exec.Command("go", "build", "-o", e.bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	if err := os.WriteFile(e.ssh, []byte(fakeSSH), 0o755); err != nil {
		t.Fatal(err)
	}
	e.conf = e.writeConfig("data", "authorized_keys")
	return e
}

// writeConfig writes a stabbur.conf for a data directory and authorized_keys
// file (relative to the test directory) and returns its path.
func (e *env) writeConfig(data, ak string) string {
	e.root, e.ak = filepath.Join(e.dir, data), filepath.Join(e.dir, "home", ak)
	conf := filepath.Join(e.dir, data+".conf")
	content := "host = \"git.test\"\ndata_dir = \"" + e.root + "\"\nauthorized_keys = \"" + e.ak + "\"\n"
	if err := os.WriteFile(conf, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return conf
}

func (e *env) environ(extra ...string) []string {
	return append(append(os.Environ(), extra...),
		"AK_FILE="+e.ak, "STABBUR_NO_SYSLOG=1",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"GIT_SSH="+e.ssh, "GIT_SSH_VARIANT=simple", "GIT_TERMINAL_PROMPT=0")
}

// host runs stabbur directly, as the git user on the host would.
func (e *env) host(stdin string, args ...string) res {
	cmd := exec.Command(e.bin, append([]string{"--config", e.conf}, args...)...)
	cmd.Env = e.environ()
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return res{string(out), err}
}

// ssh runs a remote command as the holder of key, through authorized_keys.
func (e *env) sshCmd(key, remote, stdin string) res {
	cmd := exec.Command(e.ssh, "git.test", remote)
	cmd.Env = e.environ("FAKE_SSH_KEY=" + keyData(key))
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return res{string(out), err}
}

// git runs git in dir as the holder of key.
func (e *env) git(key, dir string, args ...string) res {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = e.environ("FAKE_SSH_KEY=" + keyData(key))
	out, err := cmd.CombinedOutput()
	return res{string(out), err}
}

func keyData(line string) string { return strings.Fields(line)[1] }

type res struct {
	out string
	err error
}

func ok(t *testing.T, r res) string {
	t.Helper()
	if r.err != nil {
		t.Fatalf("unexpected failure: %v\n%s", r.err, r.out)
	}
	return r.out
}

func fails(t *testing.T, r res, want string) {
	t.Helper()
	if r.err == nil {
		t.Fatalf("expected failure containing %q, got success:\n%s", want, r.out)
	}
	if !strings.Contains(r.out, want) {
		t.Fatalf("expected output containing %q, got:\n%s", want, r.out)
	}
}

func TestEndToEnd(t *testing.T) {
	e := setupEnv(t)
	rootKey, aliceKey, aliceKey2 := testkeys.Ed25519("root@laptop"), testkeys.Ed25519("alice@laptop"), testkeys.Ed25519("alice@desktop")

	ok(t, e.host(rootKey+"\n", "init", "--admin", "root"))
	fails(t, e.host(aliceKey+"\n", "init", "--admin", "alice"), "already users")
	ak, _ := os.ReadFile(e.ak)
	if !strings.Contains(string(ak), `command="`+e.bin+" --config "+e.conf+` serve root",restrict,pty ssh-ed25519`) {
		t.Fatalf("authorized_keys:\n%s", ak)
	}

	// Admin sets things up over SSH.
	ok(t, e.sshCmd(rootKey, "repo create infra", ""))
	ok(t, e.sshCmd(rootKey, "repo create ggid/api", ""))
	ok(t, e.sshCmd(rootKey, "user add alice", aliceKey+"\n"))
	ok(t, e.sshCmd(rootKey, "grant alice infra read", ""))
	ok(t, e.sshCmd(rootKey, "grant alice 'ggid/*' write", ""))
	if out := ok(t, e.sshCmd(rootKey, "access", "")); !strings.Contains(out, "ggid/*   alice  write") {
		t.Fatalf("access:\n%s", out)
	}

	// Admin pushes a first commit to infra.
	work := filepath.Join(e.dir, "root-infra")
	ok(t, e.git(rootKey, e.dir, "clone", "git@git.test:infra.git", work))
	os.WriteFile(filepath.Join(work, "README.md"), []byte("hello\n"), 0o644)
	ok(t, e.git(rootKey, work, "add", "."))
	ok(t, e.git(rootKey, work, "commit", "-m", "first"))
	ok(t, e.git(rootKey, work, "push", "origin", "HEAD:main"))

	// Alice can read infra but not push to it.
	aliceInfra := filepath.Join(e.dir, "alice-infra")
	ok(t, e.git(aliceKey, e.dir, "clone", "ssh://git@git.test/infra.git", aliceInfra))
	if b, _ := os.ReadFile(filepath.Join(aliceInfra, "README.md")); string(b) != "hello\n" {
		t.Fatalf("clone content %q", b)
	}
	os.WriteFile(filepath.Join(aliceInfra, "x"), []byte("x"), 0o644)
	ok(t, e.git(aliceKey, aliceInfra, "add", "."))
	ok(t, e.git(aliceKey, aliceInfra, "commit", "-m", "nope"))
	fails(t, e.git(aliceKey, aliceInfra, "push", "origin", "main"), "read-only access to infra")

	// Alice can push to ggid/api.
	aliceAPI := filepath.Join(e.dir, "alice-api")
	ok(t, e.git(aliceKey, e.dir, "clone", "git@git.test:ggid/api.git", aliceAPI))
	os.WriteFile(filepath.Join(aliceAPI, "main.go"), []byte("package main\n"), 0o644)
	ok(t, e.git(aliceKey, aliceAPI, "add", "."))
	ok(t, e.git(aliceKey, aliceAPI, "commit", "-m", "api"))
	ok(t, e.git(aliceKey, aliceAPI, "push", "origin", "HEAD:main"))
	if out := ok(t, e.sshCmd(aliceKey, "repo info ggid/api", "")); !strings.Contains(out, "main") || !strings.Contains(out, "api") {
		t.Fatalf("repo info:\n%s", out)
	}

	// Repos she has no access to look the same as missing ones.
	ok(t, e.sshCmd(rootKey, "repo create secret", ""))
	fails(t, e.git(aliceKey, e.dir, "clone", "git@git.test:secret.git", filepath.Join(e.dir, "s1")), "repository not found or access denied")
	fails(t, e.git(aliceKey, e.dir, "clone", "git@git.test:nothing.git", filepath.Join(e.dir, "s2")), "repository not found or access denied")

	// Alice only sees what she can access, and cannot do admin things.
	out := ok(t, e.sshCmd(aliceKey, "repos", ""))
	if strings.Contains(out, "secret") || !strings.Contains(out, "infra") {
		t.Fatalf("repos for alice:\n%s", out)
	}
	fails(t, e.sshCmd(aliceKey, "grant alice secret write", ""), "permission denied")
	fails(t, e.sshCmd(aliceKey, "user add mallory", testkeys.Ed25519("m")), "permission denied")

	// Alice manages her own keys; the new key works right away.
	ok(t, e.sshCmd(aliceKey, "key add "+aliceKey2, ""))
	if out := ok(t, e.sshCmd(aliceKey2, "whoami", "")); strings.TrimSpace(out) != "alice (user)" {
		t.Fatalf("whoami with second key: %q", out)
	}

	// Hostile input never reaches a shell or the file system.
	for _, remote := range []string{
		"git-upload-pack 'infra.git'; touch " + filepath.Join(e.dir, "pwned"),
		"git-upload-pack '../../etc'",
		"git-upload-pack '$(touch " + filepath.Join(e.dir, "pwned") + ")'",
		"sh -c 'touch " + filepath.Join(e.dir, "pwned") + "'",
		"/bin/sh",
	} {
		if r := e.sshCmd(aliceKey, remote, ""); r.err == nil {
			t.Errorf("%q succeeded:\n%s", remote, r.out)
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, "pwned")); err == nil {
		t.Fatal("command injection worked")
	}

	// Without a command and without a terminal you get help, not a shell.
	if out := ok(t, e.sshCmd(aliceKey, "", "")); !strings.Contains(out, "Hi alice! stabbur has no shell") {
		t.Fatalf("no-command output:\n%s", out)
	}

	// A stale authorized_keys line for a deleted user is refused.
	staleAK, _ := os.ReadFile(e.ak)
	ok(t, e.sshCmd(rootKey, "user rm alice", ""))
	if out, _ := os.ReadFile(e.ak); bytes.Contains(out, []byte(keyData(aliceKey))) {
		t.Fatal("deleted user's key still in authorized_keys")
	}
	os.WriteFile(e.ak, staleAK, 0o600)
	fails(t, e.sshCmd(aliceKey, "repos", ""), "access denied")

	// Host CLI works with full rights.
	if out := ok(t, e.host("", "user", "list")); !strings.Contains(out, "root  admin") {
		t.Fatalf("host user list:\n%s", out)
	}

	// Backup without [backup] configured needs --output.
	fails(t, e.host("", "backup"), "no [backup] in the configuration")
	archive := filepath.Join(e.dir, "backup.tar.gz")
	if out := ok(t, e.host("", "backup", "--output", archive)); !strings.Contains(out, "3 repositories") {
		t.Fatalf("backup:\n%s", out)
	}

	// Restore into a fresh server (new data directory and authorized_keys)
	// and clone from it with the old key.
	e.conf = e.writeConfig("data2", "authorized_keys2")
	if out := ok(t, e.host("", "restore", archive)); !strings.Contains(out, "restored 3 repositories") {
		t.Fatalf("restore:\n%s", out)
	}
	restored := filepath.Join(e.dir, "restored-api")
	ok(t, e.git(rootKey, e.dir, "clone", "git@git.test:ggid/api.git", restored))
	if b, _ := os.ReadFile(filepath.Join(restored, "main.go")); string(b) != "package main\n" {
		t.Fatalf("restored content %q", b)
	}
	if out := ok(t, e.sshCmd(rootKey, "repos", "")); !strings.Contains(out, "secret") || !strings.Contains(out, "infra") {
		t.Fatalf("repos after restore:\n%s", out)
	}
	fails(t, e.host("", "restore", archive), "already has users or repositories")
	if _, err := os.Stat(filepath.Join(e.root, "stabbur.conf.from-backup")); err != nil {
		t.Fatal("backed-up config not saved next to the data")
	}
}
