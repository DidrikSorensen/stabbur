package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/DidrikSorensen/stabbur/internal/names"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
)

// State files are the small text files that, together with the repositories,
// make up everything stabbur knows. Paths are relative to the data directory.
const (
	AdminsFile = "admins"
	AccessFile = "access.conf"
)

// StateFiles returns every state file (relative path → content). Call it
// inside Update to get a consistent snapshot.
func (s *Store) StateFiles() (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, name := range []string{AdminsFile, AccessFile} {
		data, err := os.ReadFile(s.path(name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files[name] = data
	}
	users, err := s.Users()
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		data, err := os.ReadFile(s.path("users", u+".keys"))
		if err != nil {
			return nil, err
		}
		files["users/"+u+".keys"] = data
	}
	return files, nil
}

// IsEmpty reports whether there are no users and no repositories.
func (s *Store) IsEmpty() (bool, error) {
	users, err := s.Users()
	if err != nil {
		return false, err
	}
	repos, err := s.Repos()
	if err != nil {
		return false, err
	}
	return len(users) == 0 && len(repos) == 0, nil
}

// RestoreState validates a complete set of state files and writes them. Call
// it inside Update on an empty store. Nothing is written if anything is invalid.
func (s *Store) RestoreState(files map[string][]byte) error {
	seen := map[string]string{} // key blob → user
	for name, data := range files {
		switch {
		case name == AdminsFile:
			for l := range strings.SplitSeq(string(data), "\n") {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
					if err := names.ValidUser(l); err != nil {
						return fmt.Errorf("%s: %w", name, err)
					}
				}
			}
		case name == AccessFile:
			for l := range strings.SplitSeq(string(data), "\n") {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
					if _, err := parseRule(l); err != nil {
						return fmt.Errorf("%s: %w", name, err)
					}
				}
			}
		case strings.HasPrefix(name, "users/") && strings.HasSuffix(name, ".keys"):
			user := strings.TrimSuffix(strings.TrimPrefix(name, "users/"), ".keys")
			if err := names.ValidUser(user); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			keys, err := sshkey.ParseAll(string(data))
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if len(keys) == 0 {
				return fmt.Errorf("%s: no keys", name)
			}
			for _, k := range keys {
				if other, dup := seen[string(k.Blob)]; dup {
					return fmt.Errorf("key %s belongs to both %s and %s", k.Fingerprint(), other, user)
				}
				seen[string(k.Blob)] = user
			}
		default:
			return fmt.Errorf("unexpected state file %q", name)
		}
	}
	if err := s.Init(); err != nil {
		return err
	}
	for name, data := range files {
		if err := writeFileAtomic(s.path(filepath.FromSlash(name)), data, 0o640); err != nil {
			return err
		}
	}
	return nil
}

// RepoHead returns the branch HEAD points to ("main" if unknown).
func (s *Store) RepoHead(name string) string {
	out, err := exec.Command("git", "--git-dir", s.RepoPath(name), "symbolic-ref", "--short", "HEAD").Output()
	if head := strings.TrimSpace(string(out)); err == nil && branchRe.MatchString(head) {
		return head
	}
	return "main"
}

// BundleRepo writes a git bundle with all refs of a repository to dest. It
// returns empty=true (and writes nothing) for a repository without refs.
func (s *Store) BundleRepo(name, dest string) (empty bool, err error) {
	dir := s.RepoPath(name)
	refs, err := exec.Command("git", "--git-dir", dir, "for-each-ref", "--count=1", "--format=%(refname)").Output()
	if err != nil {
		return false, fmt.Errorf("%s: git for-each-ref: %w", name, err)
	}
	if len(bytes.TrimSpace(refs)) == 0 {
		return true, nil
	}
	cmd := exec.Command("git", "--git-dir", dir, "bundle", "create", "--quiet", dest, "--all")
	if out, err := cmd.CombinedOutput(); err != nil {
		return false, fmt.Errorf("%s: git bundle: %v: %s", name, err, bytes.TrimSpace(out))
	}
	return false, nil
}

// ImportRepo creates a repository from a bundle (or an empty one if bundle
// is ""), with HEAD pointing to head.
func (s *Store) ImportRepo(name, head, bundle string) error {
	if err := s.createRepo(name, head); err != nil {
		return err
	}
	if bundle == "" {
		return nil
	}
	dir := s.RepoPath(name)
	for _, args := range [][]string{
		{"bundle", "verify", "--quiet", bundle},
		{"fetch", "--quiet", bundle, "+refs/*:refs/*"},
	} {
		cmd := exec.Command("git", append([]string{"--git-dir", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			os.RemoveAll(dir)
			return fmt.Errorf("%s: git %s: %v: %s", name, args[0], err, bytes.TrimSpace(out))
		}
	}
	return nil
}
