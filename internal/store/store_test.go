package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DidrikSorensen/stabbur/internal/sshkey"
	"github.com/DidrikSorensen/stabbur/internal/testkeys"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s := &Store{
		Root:           filepath.Join(dir, "data"),
		AuthorizedKeys: filepath.Join(dir, "home", ".ssh", "authorized_keys"),
		Bin:            "/usr/local/bin/stabbur",
		Server:         Config{Host: "git.example.com"},
	}
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	return s
}

func key(t *testing.T, comment string) sshkey.Key {
	t.Helper()
	k, err := sshkey.Parse(testkeys.Ed25519(comment))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestUsersAndKeys(t *testing.T) {
	s := newStore(t)
	k1, k2 := key(t, "a1"), key(t, "a2")
	if err := s.AddUser("alice", nil); err == nil {
		t.Fatal("user without keys accepted")
	}
	if err := s.AddUser("alice", []sshkey.Key{k1}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUser("alice", []sshkey.Key{k2}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate user: %v", err)
	}
	if err := s.AddUser("bob", []sshkey.Key{k1}); err == nil || !strings.Contains(err.Error(), "already belongs") {
		t.Fatalf("shared key accepted: %v", err)
	}
	if err := s.AddUser("Bad", []sshkey.Key{k2}); err == nil {
		t.Fatal("invalid name accepted")
	}
	if err := s.AddKey("alice", k2); err != nil {
		t.Fatal(err)
	}
	if err := s.AddKey("alice", k2); err == nil {
		t.Fatal("same key added twice")
	}
	keys, _ := s.Keys("alice")
	if len(keys) != 2 {
		t.Fatalf("want 2 keys, got %d", len(keys))
	}
	if err := s.RemoveKey("alice", k1.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveKey("alice", k2.Fingerprint()); err == nil {
		t.Fatal("removed last key")
	}
	if err := s.RemoveKey("alice", "SHA256:nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing key: %v", err)
	}
	users, _ := s.Users()
	if len(users) != 1 || users[0] != "alice" {
		t.Fatalf("users = %v", users)
	}
}

func TestLevels(t *testing.T) {
	s := newStore(t)
	for _, u := range []string{"admin", "alice", "bob"} {
		if err := s.AddUser(u, []sshkey.Key{key(t, u)}); err != nil {
			t.Fatal(err)
		}
	}
	must(t, s.SetAdmin("admin", true))
	must(t, s.Grant("ggid/*", "alice", Write))
	must(t, s.Grant("infra", "alice", Read))
	must(t, s.Grant("static", AllUsers, Read))
	must(t, s.Grant("infra", "bob", Write))

	cases := []struct {
		user, repo string
		want       Level
	}{
		{"admin", "anything", Write},
		{"alice", "ggid/api", Write},
		{"alice", "ggid", None},
		{"alice", "infra", Read},
		{"alice", "static", Read},
		{"alice", "keyd", None},
		{"bob", "infra", Write},
		{"bob", "ggid/api", None},
		{"bob", "static", Read},
		{"ghost", "static", None}, // unknown users get nothing, even from "*"
	}
	for _, c := range cases {
		if got := s.Level(c.user, c.repo); got != c.want {
			t.Errorf("Level(%s, %s) = %s, want %s", c.user, c.repo, got, c.want)
		}
	}

	// Raising and lowering replaces the rule instead of adding a second one.
	must(t, s.Grant("infra", "alice", Write))
	must(t, s.Grant("infra", "alice", Read))
	if got := s.Level("alice", "infra"); got != Read {
		t.Fatalf("after downgrade: %s", got)
	}
	rules, _ := s.Rules()
	if len(rules) != 4 {
		t.Fatalf("want 4 rules, got %v", rules)
	}

	must(t, s.Revoke("infra", "alice"))
	if got := s.Level("alice", "infra"); got != None {
		t.Fatalf("after revoke: %s", got)
	}
	if err := s.Revoke("infra", "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double revoke: %v", err)
	}
	if err := s.Grant("infra", "ghost", Read); !errors.Is(err, ErrNotFound) {
		t.Fatalf("grant to unknown user: %v", err)
	}
	if err := s.Grant("../x", "alice", Read); err == nil {
		t.Fatal("bad pattern accepted")
	}

	// Removing a user removes their rules and admin flag.
	must(t, s.RemoveUser("bob"))
	rules, _ = s.Rules()
	for _, r := range rules {
		if r.User == "bob" {
			t.Fatalf("rule left for removed user: %v", r)
		}
	}
}

func TestBrokenAccessConfFailsClosed(t *testing.T) {
	s := newStore(t)
	must(t, s.AddUser("alice", []sshkey.Key{key(t, "a")}))
	must(t, s.Grant("*", "alice", Write))
	f, _ := os.OpenFile(filepath.Join(s.Root, "access.conf"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("this is not a rule\n")
	f.Close()
	if got := s.Level("alice", "infra"); got != None {
		t.Fatalf("broken access.conf gave %s", got)
	}
	if err := s.Grant("x", "alice", Read); err == nil {
		t.Fatal("rewrote a broken access.conf")
	}
}

func TestGrantKeepsComments(t *testing.T) {
	s := newStore(t)
	must(t, s.AddUser("alice", []sshkey.Key{key(t, "a")}))
	os.WriteFile(filepath.Join(s.Root, "access.conf"), []byte("# team rules\ninfra alice read\n\n# end\n"), 0o640)
	must(t, s.Grant("infra", "alice", Write))
	data, _ := os.ReadFile(filepath.Join(s.Root, "access.conf"))
	if !strings.Contains(string(data), "# team rules") || !strings.Contains(string(data), "# end") ||
		strings.Contains(string(data), "infra alice read") || !strings.Contains(string(data), "infra alice write") {
		t.Fatalf("access.conf = %q", data)
	}
}

func TestAdmins(t *testing.T) {
	s := newStore(t)
	if err := s.SetAdmin("ghost", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("admin for unknown user: %v", err)
	}
	must(t, s.AddUser("alice", []sshkey.Key{key(t, "a")}))
	must(t, s.SetAdmin("alice", true))
	must(t, s.SetAdmin("alice", true))
	if a, _ := s.Admins(); len(a) != 1 || !s.IsAdmin("alice") {
		t.Fatalf("admins = %v", a)
	}
	must(t, s.RemoveUser("alice"))
	if a, _ := s.Admins(); len(a) != 0 {
		t.Fatalf("admin left after user removal: %v", a)
	}
}

func TestRepos(t *testing.T) {
	s := newStore(t)
	for _, r := range []string{"infra", "ggid/api", "ggid/plugins/x"} {
		must(t, s.CreateRepo(r))
	}
	if err := s.CreateRepo("infra"); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate repo: %v", err)
	}
	for _, bad := range []string{"../evil", "infra.git", "/abs"} {
		if err := s.CreateRepo(bad); err == nil {
			t.Fatalf("CreateRepo(%q) accepted", bad)
		}
	}
	repos, err := s.Repos()
	if err != nil || strings.Join(repos, ",") != "ggid/api,ggid/plugins/x,infra" {
		t.Fatalf("repos = %v, %v", repos, err)
	}
	if !s.RepoExists("ggid/api") || s.RepoExists("ggid") || s.RepoExists("nope") {
		t.Fatal("RepoExists wrong")
	}
	head, _ := os.ReadFile(filepath.Join(s.RepoPath("infra"), "HEAD"))
	if strings.TrimSpace(string(head)) != "ref: refs/heads/main" {
		t.Fatalf("HEAD = %q", head)
	}
}

func TestSyncAuthorizedKeys(t *testing.T) {
	s := newStore(t)
	a1, a2, b := key(t, "a1"), key(t, "a2"), key(t, "b")
	must(t, s.AddUser("alice", []sshkey.Key{a1, a2}))
	must(t, s.AddUser("bob", []sshkey.Key{b}))
	must(t, s.SyncAuthorizedKeys())
	data, err := os.ReadFile(s.AuthorizedKeys)
	if err != nil {
		t.Fatal(err)
	}
	want := AuthorizedKeysHeader +
		`command="/usr/local/bin/stabbur serve alice",restrict,pty ` + a1.String() + "\n" +
		`command="/usr/local/bin/stabbur serve alice",restrict,pty ` + a2.String() + "\n" +
		`command="/usr/local/bin/stabbur serve bob",restrict,pty ` + b.String() + "\n"
	if string(data) != want {
		t.Fatalf("authorized_keys:\n%s\nwant:\n%s", data, want)
	}
	fi, _ := os.Stat(s.AuthorizedKeys)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}

	s.ConfigPath = "/opt/stabbur/stabbur.conf"
	must(t, s.SyncAuthorizedKeys())
	data, _ = os.ReadFile(s.AuthorizedKeys)
	if !strings.Contains(string(data), `command="/usr/local/bin/stabbur --config /opt/stabbur/stabbur.conf serve bob",restrict,pty `) {
		t.Fatalf("custom config path not in forced command:\n%s", data)
	}

	s.Bin = `/usr/bin/x" evil`
	if err := s.SyncAuthorizedKeys(); err == nil {
		t.Fatal("unsafe binary path accepted")
	}
	s.Bin, s.ConfigPath = "/usr/local/bin/stabbur", "/etc/x y.conf"
	if err := s.SyncAuthorizedKeys(); err == nil {
		t.Fatal("unsafe config path accepted")
	}
}

func TestConfig(t *testing.T) {
	s := newStore(t)
	cfg, err := s.LoadConfig()
	if err != nil || cfg.CloneURL("infra") != "git@git.example.com:infra.git" {
		t.Fatalf("%+v %v", cfg, err)
	}
	cfg.Port = 2222
	if got := cfg.CloneURL("ggid/api"); got != "ssh://git@git.example.com:2222/ggid/api.git" {
		t.Fatal(got)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
