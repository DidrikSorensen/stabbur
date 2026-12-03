package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DidrikSorensen/stabbur/internal/config"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
	"github.com/DidrikSorensen/stabbur/internal/store"
	"github.com/DidrikSorensen/stabbur/internal/testkeys"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	st := &store.Store{
		Root:           filepath.Join(dir, "data"),
		AuthorizedKeys: filepath.Join(dir, "ak"),
		Bin:            "/usr/local/bin/stabbur",
		Server:         store.Config{Host: "git.example.com"},
	}
	if err := st.Init(); err != nil {
		t.Fatal(err)
	}
	return st
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// populate creates users, rules and three repositories: one with two branches
// and HEAD on "trunk", one with a tag, and one empty.
func populate(t *testing.T, st *store.Store) {
	t.Helper()
	k := func() []sshkey.Key {
		key, err := sshkey.Parse(testkeys.Ed25519("k"))
		must(t, err)
		return []sshkey.Key{key}
	}
	must(t, st.AddUser("root", k()))
	must(t, st.SetAdmin("root", true))
	must(t, st.AddUser("alice", k()))
	must(t, os.WriteFile(filepath.Join(st.Root, "access.conf"), []byte("# team rules\n"), 0o640))
	must(t, st.Grant("ggid/*", "alice", store.Write))
	must(t, st.Grant("infra", store.AllUsers, store.Read))

	must(t, st.ImportRepo("infra", "trunk", ""))
	must(t, st.CreateRepo("ggid/api"))
	must(t, st.CreateRepo("empty"))

	work := t.TempDir()
	git(t, work, "init", "-q", "-b", "trunk")
	must(t, os.WriteFile(filepath.Join(work, "a"), []byte("a\n"), 0o644))
	git(t, work, "add", ".")
	git(t, work, "commit", "-qm", "one")
	git(t, work, "checkout", "-qb", "feature")
	must(t, os.WriteFile(filepath.Join(work, "b"), []byte("b\n"), 0o644))
	git(t, work, "add", ".")
	git(t, work, "commit", "-qm", "two")
	git(t, work, "tag", "v1")
	git(t, work, "push", "-q", st.RepoPath("infra"), "trunk", "feature")
	git(t, work, "push", "-q", st.RepoPath("ggid/api"), "feature:main", "v1")
}

func refs(t *testing.T, st *store.Store, repo string) string {
	return git(t, ".", "--git-dir", st.RepoPath(repo), "for-each-ref", "--format=%(refname) %(objectname)")
}

func TestRoundTrip(t *testing.T) {
	src := newStore(t)
	populate(t, src)
	conf := filepath.Join(t.TempDir(), "stabbur.conf")
	must(t, os.WriteFile(conf, []byte("host = \"git.example.com\"\n"), 0o640))

	var archive bytes.Buffer
	m, err := Create(src, &archive, Options{Host: "srv1", Version: "test", ConfigFile: conf})
	must(t, err)
	if len(m.Repos) != 3 || m.Host != "srv1" {
		t.Fatalf("manifest %+v", m)
	}

	dst := newStore(t)
	res, err := Restore(dst, bytes.NewReader(archive.Bytes()), false, "")
	must(t, err)
	if string(res.Config) != "host = \"git.example.com\"\n" {
		t.Fatalf("config %q", res.Config)
	}

	srcState, _ := src.StateFiles()
	dstState, _ := dst.StateFiles()
	if len(srcState) != len(dstState) {
		t.Fatalf("state files %d vs %d", len(srcState), len(dstState))
	}
	for name, data := range srcState {
		if !bytes.Equal(data, dstState[name]) {
			t.Errorf("%s differs:\n%s\nvs\n%s", name, data, dstState[name])
		}
	}
	for _, r := range []string{"infra", "ggid/api", "empty"} {
		if !dst.RepoExists(r) {
			t.Fatalf("%s not restored", r)
		}
		if a, b := refs(t, src, r), refs(t, dst, r); a != b {
			t.Errorf("%s refs differ:\n%s\nvs\n%s", r, a, b)
		}
		if a, b := src.RepoHead(r), dst.RepoHead(r); a != b {
			t.Errorf("%s HEAD %s vs %s", r, a, b)
		}
	}
	if dst.Level("alice", "ggid/api") != store.Write || !dst.IsAdmin("root") {
		t.Fatal("access not restored")
	}
	ak, _ := os.ReadFile(dst.AuthorizedKeys)
	if !strings.Contains(string(ak), "serve alice") || !strings.Contains(string(ak), "serve root") {
		t.Fatalf("authorized_keys not regenerated:\n%s", ak)
	}
	git(t, ".", "--git-dir", dst.RepoPath("infra"), "fsck", "--strict")

	// Restoring again into a non-empty store is refused without --force.
	if _, err := Restore(dst, bytes.NewReader(archive.Bytes()), false, ""); err == nil {
		t.Fatal("restore over existing data accepted")
	}
}

// tarball builds an archive from raw entries.
func tarball(t *testing.T, entries map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		must(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}))
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestRestoreRejectsHostileArchives(t *testing.T) {
	manifest := `{"format":1,"repos":[]}`
	cases := map[string]map[string]string{
		"no manifest":       {"state/admins": "root\n"},
		"future format":     {"MANIFEST.json": `{"format":99}`},
		"path traversal":    {"MANIFEST.json": manifest, "state/../../evil": "x"},
		"unknown state":     {"MANIFEST.json": manifest, "state/authorized_keys": "x"},
		"bad repo name":     {"MANIFEST.json": manifest, "repos/../evil.bundle": "x"},
		"unexpected entry":  {"MANIFEST.json": manifest, "etc/passwd": "x"},
		"bad key":           {"MANIFEST.json": manifest, "state/users/alice.keys": `command="sh" ssh-ed25519 AAAA`},
		"bad user name":     {"MANIFEST.json": manifest, "state/users/Al ice.keys": testkeys.Ed25519("")},
		"bad access line":   {"MANIFEST.json": manifest, "state/access.conf": "* alice everything\n"},
		"missing bundle":    {"MANIFEST.json": `{"format":1,"repos":[{"name":"infra","head":"main","empty":false}]}`},
		"bad head":          {"MANIFEST.json": `{"format":1,"repos":[{"name":"infra","head":"-x","empty":true}]}`},
		"bad repo manifest": {"MANIFEST.json": `{"format":1,"repos":[{"name":"../x","head":"main","empty":true}]}`},
		"garbage bundle":    {"MANIFEST.json": `{"format":1,"repos":[{"name":"x","head":"main","empty":false}]}`, "repos/x.bundle": "not a bundle", "state/admins": "root\n"},
	}
	for name, entries := range cases {
		st := newStore(t)
		if _, err := Restore(st, bytes.NewReader(tarball(t, entries)), false, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(st.Root), "evil")); err == nil {
			t.Fatalf("%s: wrote outside the data directory", name)
		}
		if empty, _ := st.IsEmpty(); !empty {
			t.Errorf("%s: left a partial restore", name)
		}
		if files, _ := st.StateFiles(); len(files) > 0 {
			t.Errorf("%s: wrote state files %v", name, files)
		}
	}
	// A symlink entry is refused.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "state/admins", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"})
	tw.Close()
	gz.Close()
	if _, err := Restore(newStore(t), &buf, false, ""); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := Restore(newStore(t), strings.NewReader("plain text"), false, ""); err == nil {
		t.Fatal("non-gzip accepted")
	}
}

// fakeS3 stores objects in memory and checks that requests are signed.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIATEST/") {
		http.Error(w, "unsigned", http.StatusForbidden)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.objects[r.URL.Path] = body
		w.Header().Set("ETag", `"x"`)
	case http.MethodGet:
		body, ok := f.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `<?xml version="1.0"?><Error><Code>NoSuchKey</Code></Error>`)
			return
		}
		w.Write(body)
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

func TestS3UploadDownload(t *testing.T) {
	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	b := config.Backup{Bucket: "backups", Region: "us-east-1", Endpoint: srv.URL, PathStyle: true, Prefix: "srv1"}
	cred := config.Credentials{KeyID: "AKIATEST", Secret: "secret"}

	src := newStore(t)
	populate(t, src)
	file := filepath.Join(t.TempDir(), "a.tar.gz")
	f, _ := os.Create(file)
	m, err := Create(src, f, Options{Host: "srv1"})
	must(t, err)
	f.Close()

	s3c := NewS3(b, cred)
	key := s3c.Key(m.Created)
	if !strings.HasPrefix(key, "srv1/stabbur-") || !strings.HasSuffix(key, ".tar.gz") {
		t.Fatalf("key %q", key)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sum, err := s3c.Upload(ctx, key, file)
	must(t, err)
	if len(fake.objects["/backups/"+key]) == 0 || !strings.HasPrefix(string(fake.objects["/backups/"+key+".sha256"]), sum) {
		t.Fatalf("objects: %v", keys(fake.objects))
	}
	if _, err := s3c.Test(ctx); err != nil {
		t.Fatal(err)
	}

	got := filepath.Join(t.TempDir(), "b.tar.gz")
	must(t, Download(ctx, b, cred, "s3://backups/"+key, got))
	dst := newStore(t)
	in, _ := os.Open(got)
	defer in.Close()
	if _, err := Restore(dst, in, false, ""); err != nil {
		t.Fatal(err)
	}
	if refs(t, src, "infra") != refs(t, dst, "infra") {
		t.Fatal("restored repo differs")
	}

	// A wrong checksum is detected.
	fake.objects["/backups/"+key+".sha256"] = []byte(strings.Repeat("0", 64) + "  x\n")
	if err := Download(ctx, b, cred, "s3://backups/"+key, filepath.Join(t.TempDir(), "c")); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("bad checksum: %v", err)
	}
	// Bad credentials are refused by the server and reported.
	if _, err := NewS3(b, config.Credentials{KeyID: "WRONG", Secret: "x"}).Test(ctx); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
