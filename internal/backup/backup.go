// Package backup creates and restores stabbur backup archives.
//
// An archive is a gzipped tar:
//
//	MANIFEST.json          version, time, host, repositories (with HEAD and whether empty)
//	stabbur.conf           the configuration file (holds no secrets)
//	state/admins           \
//	state/access.conf       > the state files, read under the store lock
//	state/users/<u>.keys   /
//	repos/<name>.bundle    one git bundle with all refs per non-empty repository
//
// Bundles are consistent snapshots even while people push, and can be cloned
// with plain git if stabbur is not at hand.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/DidrikSorensen/stabbur/internal/names"
	"github.com/DidrikSorensen/stabbur/internal/store"
)

// FormatVersion is the archive format written by this version.
const FormatVersion = 1

var branchRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)

// Manifest describes an archive.
type Manifest struct {
	Format    int        `json:"format"`
	Created   time.Time  `json:"created"`
	Host      string     `json:"host"`
	Version   string     `json:"stabbur_version"`
	Repos     []RepoInfo `json:"repos"`
	StateList []string   `json:"state"`
}

// RepoInfo is one repository in the manifest.
type RepoInfo struct {
	Name  string `json:"name"`
	Head  string `json:"head"`
	Empty bool   `json:"empty"`
}

// Options for Create.
type Options struct {
	Host       string // recorded in the manifest
	Version    string // stabbur version, recorded in the manifest
	ConfigFile string // stabbur.conf to include ("" to skip)
	TempDir    string // where bundles are staged ("" for os.TempDir)
}

// Create writes an archive of st to w.
func Create(st *store.Store, w io.Writer, opt Options) (Manifest, error) {
	m := Manifest{Format: FormatVersion, Created: time.Now().UTC().Truncate(time.Second), Host: opt.Host, Version: opt.Version}

	var state map[string][]byte
	var repos []string
	err := st.Update(func() error {
		var err error
		if state, err = st.StateFiles(); err != nil {
			return err
		}
		repos, err = st.Repos()
		return err
	})
	if err != nil {
		return m, err
	}

	tmp, err := os.MkdirTemp(opt.TempDir, "stabbur-backup-")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(tmp)

	bundles := map[string]string{}
	for i, r := range repos {
		file := filepath.Join(tmp, fmt.Sprintf("%d.bundle", i))
		empty, err := st.BundleRepo(r, file)
		if err != nil {
			return m, err
		}
		m.Repos = append(m.Repos, RepoInfo{Name: r, Head: st.RepoHead(r), Empty: empty})
		if !empty {
			bundles[r] = file
		}
	}
	for name := range state {
		m.StateList = append(m.StateList, name)
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	manifest, _ := json.MarshalIndent(m, "", "  ")
	if err := addBytes(tw, "MANIFEST.json", manifest, m.Created); err != nil {
		return m, err
	}
	if opt.ConfigFile != "" {
		data, err := os.ReadFile(opt.ConfigFile)
		if err != nil {
			return m, err
		}
		if err := addBytes(tw, "stabbur.conf", data, m.Created); err != nil {
			return m, err
		}
	}
	for name, data := range state {
		if err := addBytes(tw, "state/"+name, data, m.Created); err != nil {
			return m, err
		}
	}
	for _, r := range m.Repos {
		if r.Empty {
			continue
		}
		if err := addFile(tw, "repos/"+r.Name+".bundle", bundles[r.Name], m.Created); err != nil {
			return m, err
		}
	}
	if err := tw.Close(); err != nil {
		return m, err
	}
	return m, gz.Close()
}

func addBytes(tw *tar.Writer, name string, data []byte, t time.Time) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o640, Size: int64(len(data)), ModTime: t, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func addFile(tw *tar.Writer, name, file string, t time.Time) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o640, Size: fi.Size(), ModTime: t, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// Result of a restore.
type Result struct {
	Manifest Manifest
	Config   []byte // stabbur.conf from the archive, if present
}

const maxStateFile = 1 << 20

// Restore reads an archive and recreates the state and repositories in st,
// which must be empty unless force is set (existing repositories with the
// same name are then an error; state files are overwritten).
func Restore(st *store.Store, r io.Reader, force bool, tempDir string) (Result, error) {
	var res Result
	if err := st.Init(); err != nil { // a new server may not have the directories yet
		return res, err
	}
	empty, err := st.IsEmpty()
	if err != nil {
		return res, err
	}
	if !empty && !force {
		return res, errors.New("the data directory already has users or repositories; restore needs an empty one (or --force)")
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return res, fmt.Errorf("not a stabbur backup (gzip): %w", err)
	}
	tr := tar.NewReader(gz)

	tmp, err := os.MkdirTemp(tempDir, "stabbur-restore-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(tmp)

	state := map[string][]byte{}
	bundles := map[string]string{}
	haveManifest := false
	for i := 0; ; i++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, fmt.Errorf("reading archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return res, fmt.Errorf("unexpected entry %q in archive", h.Name)
		}
		name := h.Name
		switch {
		case name == "MANIFEST.json":
			data, err := io.ReadAll(io.LimitReader(tr, maxStateFile))
			if err != nil {
				return res, err
			}
			if err := json.Unmarshal(data, &res.Manifest); err != nil {
				return res, fmt.Errorf("MANIFEST.json: %w", err)
			}
			if res.Manifest.Format != FormatVersion {
				return res, fmt.Errorf("archive format %d is not supported by this version (%d)", res.Manifest.Format, FormatVersion)
			}
			haveManifest = true
		case name == "stabbur.conf":
			if res.Config, err = io.ReadAll(io.LimitReader(tr, maxStateFile)); err != nil {
				return res, err
			}
		case strings.HasPrefix(name, "state/"):
			rel := strings.TrimPrefix(name, "state/")
			if path.Clean(rel) != rel || strings.HasPrefix(rel, "../") {
				return res, fmt.Errorf("bad path %q in archive", name)
			}
			if h.Size > maxStateFile {
				return res, fmt.Errorf("%s is too large", name)
			}
			if state[rel], err = io.ReadAll(tr); err != nil {
				return res, err
			}
		case strings.HasPrefix(name, "repos/") && strings.HasSuffix(name, ".bundle"):
			repo := strings.TrimSuffix(strings.TrimPrefix(name, "repos/"), ".bundle")
			if n, err := names.NormalizeRepo(repo); err != nil || n != repo {
				return res, fmt.Errorf("bad repository name %q in archive", repo)
			}
			file := filepath.Join(tmp, fmt.Sprintf("%d.bundle", i))
			if err := copyToFile(file, tr); err != nil {
				return res, err
			}
			bundles[repo] = file
		default:
			return res, fmt.Errorf("unexpected entry %q in archive", name)
		}
	}
	if !haveManifest {
		return res, errors.New("not a stabbur backup (no MANIFEST.json)")
	}
	// Check everything before writing anything, so a bad archive leaves no half restore.
	for _, r := range res.Manifest.Repos {
		if n, err := names.NormalizeRepo(r.Name); err != nil || n != r.Name {
			return res, fmt.Errorf("bad repository name %q in manifest", r.Name)
		}
		if !branchRe.MatchString(r.Head) {
			return res, fmt.Errorf("bad branch name %q for %s in manifest", r.Head, r.Name)
		}
		file, ok := bundles[r.Name]
		if !ok && !r.Empty {
			return res, fmt.Errorf("archive is incomplete: no bundle for %s", r.Name)
		}
		if ok {
			if out, err := exec.Command("git", "bundle", "list-heads", file).CombinedOutput(); err != nil {
				return res, fmt.Errorf("bundle for %s is damaged: %s", r.Name, strings.TrimSpace(string(out)))
			}
		}
	}

	err = st.Update(func() error {
		if err := st.RestoreState(state); err != nil {
			return err
		}
		for _, r := range res.Manifest.Repos {
			if err := st.ImportRepo(r.Name, r.Head, bundles[r.Name]); err != nil {
				return err
			}
		}
		return st.SyncAuthorizedKeys()
	})
	return res, err
}

func copyToFile(file string, r io.Reader) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
