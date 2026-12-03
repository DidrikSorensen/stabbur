package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DidrikSorensen/stabbur/internal/sshkey"
	"github.com/DidrikSorensen/stabbur/internal/store"
	"github.com/DidrikSorensen/stabbur/internal/testkeys"
)

func setup(t *testing.T) (*store.Store, *[]string) {
	t.Helper()
	dir := t.TempDir()
	st := &store.Store{
		Root:           filepath.Join(dir, "data"),
		AuthorizedKeys: filepath.Join(dir, "ak"),
		Bin:            "/usr/local/bin/stabbur",
		Server:         store.Config{Host: "git.example.com"},
	}
	must(t, st.Init())
	must(t, st.AddUser("root", []sshkey.Key{key(t)}))
	must(t, st.SetAdmin("root", true))
	must(t, st.AddUser("alice", []sshkey.Key{key(t)}))
	must(t, st.AddUser("bob", []sshkey.Key{key(t)}))
	must(t, st.CreateRepo("infra"))
	must(t, st.CreateRepo("secret"))
	must(t, st.Grant("infra", "alice", store.Read))
	return st, new([]string)
}

func as(st *store.Store, log *[]string, user string) *Service {
	return &Service{Store: st, Actor: user, Audit: func(m string) { *log = append(*log, m) }}
}

func key(t *testing.T) sshkey.Key {
	k, err := sshkey.Parse(testkeys.Ed25519(""))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizeGit(t *testing.T) {
	st, log := setup(t)
	alice, bob, root := as(st, log, "alice"), as(st, log, "bob"), as(st, log, "root")

	if _, err := alice.AuthorizeGit("infra", false); err != nil {
		t.Fatalf("alice read infra: %v", err)
	}
	if _, err := alice.AuthorizeGit("infra", true); !errors.Is(err, ErrDenied) {
		t.Fatalf("alice write infra: %v", err)
	}
	// No access and non-existent look the same.
	_, e1 := alice.AuthorizeGit("secret", false)
	_, e2 := alice.AuthorizeGit("does-not-exist", false)
	if !errors.Is(e1, ErrNoRepo) || !errors.Is(e2, ErrNoRepo) || e1.Error() != e2.Error() {
		t.Fatalf("existence leaks: %v / %v", e1, e2)
	}
	if _, err := bob.AuthorizeGit("infra", false); !errors.Is(err, ErrNoRepo) {
		t.Fatalf("bob read infra: %v", err)
	}
	p, err := root.AuthorizeGit("secret", true)
	if err != nil || p != st.RepoPath("secret") {
		t.Fatalf("admin write: %q %v", p, err)
	}
	if len(*log) != 6 || !strings.Contains((*log)[0], "user=alice git repo=infra write=false result=ok") {
		t.Fatalf("audit log = %q", *log)
	}
}

func TestAdminOnly(t *testing.T) {
	st, log := setup(t)
	alice := as(st, log, "alice")
	checks := map[string]error{
		"Users":      func() error { _, err := alice.Users(); return err }(),
		"AddUser":    alice.AddUser("eve", []sshkey.Key{key(t)}),
		"RemoveUser": alice.RemoveUser("bob"),
		"SetAdmin":   alice.SetAdmin("alice", true),
		"Rules":      func() error { _, err := alice.Rules(); return err }(),
		"Grant":      alice.Grant("alice", "secret", store.Write),
		"Revoke":     alice.Revoke("alice", "infra"),
		"CreateRepo": func() error { _, err := alice.CreateRepo("new"); return err }(),
		"BobsKeys":   func() error { _, err := alice.Keys("bob"); return err }(),
		"AddBobKey":  alice.AddKeys("bob", []sshkey.Key{key(t)}),
		"RmBobKey":   alice.RemoveKey("bob", "SHA256:x"),
	}
	for name, err := range checks {
		if !errors.Is(err, ErrDenied) {
			t.Errorf("%s by non-admin: got %v, want ErrDenied", name, err)
		}
	}
	if st.IsAdmin("alice") || st.UserExists("eve") || st.Level("alice", "secret") != store.None {
		t.Fatal("a denied operation changed state")
	}
}

func TestOwnKeys(t *testing.T) {
	st, log := setup(t)
	alice := as(st, log, "alice")
	k := key(t)
	must(t, alice.AddKeys("alice", []sshkey.Key{k}))
	keys, err := alice.Keys("alice")
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys = %v, %v", keys, err)
	}
	ak, _ := os.ReadFile(st.AuthorizedKeys)
	if !strings.Contains(string(ak), k.String()) {
		t.Fatal("authorized_keys not regenerated after key add")
	}
	must(t, alice.RemoveKey("alice", k.Fingerprint()))
	ak, _ = os.ReadFile(st.AuthorizedKeys)
	if strings.Contains(string(ak), k.String()) {
		t.Fatal("authorized_keys still has removed key")
	}
}

func TestAdminOperations(t *testing.T) {
	st, log := setup(t)
	root := as(st, log, "root")
	must(t, root.AddUser("carol", []sshkey.Key{key(t)}))
	must(t, root.Grant("carol", "infra.git", store.Write)) // ".git" is tolerated
	if st.Level("carol", "infra") != store.Write {
		t.Fatal("grant did not apply")
	}
	if err := root.RemoveUser("root"); err == nil {
		t.Fatal("admin removed themselves")
	}
	if err := root.SetAdmin("root", false); err == nil {
		t.Fatal("last admin demoted")
	}
	must(t, root.SetAdmin("carol", true))
	must(t, root.SetAdmin("root", false)) // fine now, carol is admin
	if _, err := as(st, log, "root").Users(); !errors.Is(err, ErrDenied) {
		t.Fatal("demoted admin still admin")
	}
	carol := as(st, log, "carol")
	if err := carol.RemoveUser("carol"); err == nil {
		t.Fatal("removed self")
	}
	must(t, carol.RemoveUser("root"))
	ak, _ := os.ReadFile(st.AuthorizedKeys)
	if strings.Contains(string(ak), "serve root") {
		t.Fatal("removed user still in authorized_keys")
	}
}

func TestRepoInfo(t *testing.T) {
	st, log := setup(t)
	alice := as(st, log, "alice")
	info, err := alice.Repo("infra.git")
	if err != nil || info.Name != "infra" || info.Head != "main" || info.CloneURL != "git@git.example.com:infra.git" {
		t.Fatalf("%+v %v", info, err)
	}
	if _, err := alice.Repo("secret"); !errors.Is(err, ErrNoRepo) {
		t.Fatalf("secret: %v", err)
	}
	repos, _ := alice.Repos()
	if len(repos) != 1 || repos[0].Name != "infra" || repos[0].Level != store.Read {
		t.Fatalf("visible repos = %+v", repos)
	}
}
