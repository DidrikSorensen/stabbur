// Package service is the single place where stabbur decides who may do what.
// The SSH commands, the TUI and the host CLI all go through it.
package service

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/DidrikSorensen/stabbur/internal/names"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
	"github.com/DidrikSorensen/stabbur/internal/store"
)

// ErrDenied is returned when the actor lacks permission.
var ErrDenied = errors.New("permission denied")

// ErrNoRepo is returned both for missing repositories and for repositories the
// actor may not read, so that existence does not leak.
var ErrNoRepo = errors.New("repository not found or access denied")

// Service performs operations on behalf of an actor.
type Service struct {
	Store *store.Store
	// Actor is the stabbur user doing the work. Empty when Local is true.
	Actor string
	// Local is true for the host CLI (run by someone who already owns the data).
	Local bool
	// Audit receives one line per change and per git access. May be nil.
	Audit func(msg string)
}

func (s *Service) audit(format string, args ...any) {
	if s.Audit == nil {
		return
	}
	who := s.Actor
	if s.Local {
		who = "(local)"
	}
	s.Audit("user=" + who + " " + fmt.Sprintf(format, args...))
}

// Who returns a display name for the actor.
func (s *Service) Who() string {
	if s.Local {
		return "(local admin)"
	}
	return s.Actor
}

// IsAdmin reports whether the actor has admin rights.
func (s *Service) IsAdmin() bool {
	return s.Local || s.Store.IsAdmin(s.Actor)
}

func (s *Service) requireAdmin() error {
	if !s.IsAdmin() {
		return fmt.Errorf("%w: admin only", ErrDenied)
	}
	return nil
}

// requireSelfOrAdmin allows acting on one's own account, or anyone's as admin.
func (s *Service) requireSelfOrAdmin(user string) error {
	if s.IsAdmin() || (!s.Local && user == s.Actor) {
		return nil
	}
	return fmt.Errorf("%w: you can only manage your own keys", ErrDenied)
}

// mutate runs fn under the store lock and regenerates authorized_keys if
// keysChanged is set.
func (s *Service) mutate(keysChanged bool, fn func() error) error {
	return s.Store.Update(func() error {
		if err := fn(); err != nil {
			return err
		}
		if keysChanged {
			return s.Store.SyncAuthorizedKeys()
		}
		return nil
	})
}

// --- git access --------------------------------------------------------------------

// AuthorizeGit checks that the actor may run a git service on repo and returns
// the repository path.
func (s *Service) AuthorizeGit(repo string, write bool) (string, error) {
	need := store.Read
	if write {
		need = store.Write
	}
	lvl := s.level(repo)
	if lvl < store.Read || !s.Store.RepoExists(repo) {
		s.audit("git repo=%s write=%t result=denied", repo, write)
		return "", ErrNoRepo
	}
	if lvl < need {
		s.audit("git repo=%s write=%t result=denied", repo, write)
		return "", fmt.Errorf("%w: you have read-only access to %s", ErrDenied, repo)
	}
	s.audit("git repo=%s write=%t result=ok", repo, write)
	return s.Store.RepoPath(repo), nil
}

func (s *Service) level(repo string) store.Level {
	if s.Local {
		return store.Write
	}
	return s.Store.Level(s.Actor, repo)
}

// --- repositories ---------------------------------------------------------------------

// RepoEntry is a repository visible to the actor.
type RepoEntry struct {
	Name     string
	Level    store.Level
	CloneURL string
}

// Repos lists the repositories the actor can read.
func (s *Service) Repos() ([]RepoEntry, error) {
	all, err := s.Store.Repos()
	if err != nil {
		return nil, err
	}
	cfg, err := s.Store.LoadConfig()
	if err != nil {
		return nil, err
	}
	var out []RepoEntry
	for _, r := range all {
		if lvl := s.level(r); lvl >= store.Read {
			out = append(out, RepoEntry{Name: r, Level: lvl, CloneURL: cfg.CloneURL(r)})
		}
	}
	return out, nil
}

// Branch is one branch in RepoInfo.
type Branch struct {
	Name, Commit, When, Subject string
}

// RepoInfo describes one repository.
type RepoInfo struct {
	RepoEntry
	Head     string
	Branches []Branch
}

// Repo returns details about a repository the actor can read.
func (s *Service) Repo(name string) (RepoInfo, error) {
	n, err := names.NormalizeRepo(name)
	if err != nil {
		return RepoInfo{}, err
	}
	lvl := s.level(n)
	if lvl < store.Read || !s.Store.RepoExists(n) {
		return RepoInfo{}, ErrNoRepo
	}
	cfg, err := s.Store.LoadConfig()
	if err != nil {
		return RepoInfo{}, err
	}
	info := RepoInfo{RepoEntry: RepoEntry{Name: n, Level: lvl, CloneURL: cfg.CloneURL(n)}}
	dir := s.Store.RepoPath(n)
	if out, err := git(dir, "symbolic-ref", "--short", "HEAD"); err == nil {
		info.Head = strings.TrimSpace(out)
	}
	out, err := git(dir, "for-each-ref", "--sort=-committerdate",
		"--format=%(refname:short)%00%(objectname:short)%00%(committerdate:relative)%00%(contents:subject)", "refs/heads")
	if err != nil {
		return info, err
	}
	for l := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if f := strings.Split(l, "\x00"); len(f) == 4 {
			info.Branches = append(info.Branches, Branch{Name: f[0], Commit: f[1], When: f[2], Subject: f[3]})
		}
	}
	return info, nil
}

// CreateRepo creates a repository (admin only).
func (s *Service) CreateRepo(name string) (RepoEntry, error) {
	if err := s.requireAdmin(); err != nil {
		return RepoEntry{}, err
	}
	n, err := names.NormalizeRepo(name)
	if err != nil {
		return RepoEntry{}, err
	}
	if err := s.mutate(false, func() error { return s.Store.CreateRepo(n) }); err != nil {
		return RepoEntry{}, err
	}
	s.audit("repo-create repo=%s", n)
	cfg, err := s.Store.LoadConfig()
	if err != nil {
		return RepoEntry{}, err
	}
	return RepoEntry{Name: n, Level: store.Write, CloneURL: cfg.CloneURL(n)}, nil
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"--git-dir", dir}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", args[0], err, bytes.TrimSpace(stderr.Bytes()))
	}
	return string(out), nil
}

// --- users ----------------------------------------------------------------------------

// UserEntry is one user in a listing.
type UserEntry struct {
	Name  string
	Admin bool
	Keys  int
}

// Users lists all users (admin only).
func (s *Service) Users() ([]UserEntry, error) {
	if err := s.requireAdmin(); err != nil {
		return nil, err
	}
	users, err := s.Store.Users()
	if err != nil {
		return nil, err
	}
	admins, err := s.Store.Admins()
	if err != nil {
		return nil, err
	}
	out := make([]UserEntry, 0, len(users))
	for _, u := range users {
		keys, err := s.Store.Keys(u)
		if err != nil {
			return nil, err
		}
		out = append(out, UserEntry{Name: u, Admin: slices.Contains(admins, u), Keys: len(keys)})
	}
	return out, nil
}

// AddUser creates a user with the given keys (admin only).
func (s *Service) AddUser(name string, keys []sshkey.Key) error {
	if err := s.requireAdmin(); err != nil {
		return err
	}
	if err := s.mutate(true, func() error { return s.Store.AddUser(name, keys) }); err != nil {
		return err
	}
	s.audit("user-add target=%s keys=%d", name, len(keys))
	return nil
}

// RemoveUser deletes a user (admin only). You cannot remove yourself.
func (s *Service) RemoveUser(name string) error {
	if err := s.requireAdmin(); err != nil {
		return err
	}
	if !s.Local && name == s.Actor {
		return errors.New("you cannot remove yourself")
	}
	err := s.mutate(true, func() error {
		if err := s.checkNotLastAdmin(name); err != nil {
			return err
		}
		return s.Store.RemoveUser(name)
	})
	if err != nil {
		return err
	}
	s.audit("user-rm target=%s", name)
	return nil
}

// SetAdmin grants or revokes admin rights (admin only). The last admin stays.
func (s *Service) SetAdmin(name string, admin bool) error {
	if err := s.requireAdmin(); err != nil {
		return err
	}
	err := s.mutate(false, func() error {
		if !admin {
			if err := s.checkNotLastAdmin(name); err != nil {
				return err
			}
		}
		return s.Store.SetAdmin(name, admin)
	})
	if err != nil {
		return err
	}
	s.audit("admin-set target=%s admin=%t", name, admin)
	return nil
}

func (s *Service) checkNotLastAdmin(name string) error {
	admins, err := s.Store.Admins()
	if err != nil {
		return err
	}
	if slices.Contains(admins, name) && len(admins) == 1 {
		return fmt.Errorf("%q is the last admin", name)
	}
	return nil
}

// --- keys -----------------------------------------------------------------------------

// Keys lists the keys of user (self or admin).
func (s *Service) Keys(user string) ([]sshkey.Key, error) {
	if err := s.requireSelfOrAdmin(user); err != nil {
		return nil, err
	}
	return s.Store.Keys(user)
}

// AddKeys adds keys to user (self or admin).
func (s *Service) AddKeys(user string, keys []sshkey.Key) error {
	if err := s.requireSelfOrAdmin(user); err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("no key given")
	}
	err := s.mutate(true, func() error {
		for _, k := range keys {
			if err := s.Store.AddKey(user, k); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, k := range keys {
		s.audit("key-add target=%s key=%s", user, k.Fingerprint())
	}
	return nil
}

// RemoveKey removes a key by fingerprint from user (self or admin).
func (s *Service) RemoveKey(user, fingerprint string) error {
	if err := s.requireSelfOrAdmin(user); err != nil {
		return err
	}
	if err := s.mutate(true, func() error { return s.Store.RemoveKey(user, fingerprint) }); err != nil {
		return err
	}
	s.audit("key-rm target=%s key=%s", user, fingerprint)
	return nil
}

// --- access rules ---------------------------------------------------------------------

// Rules lists all access rules (admin only).
func (s *Service) Rules() ([]store.Rule, error) {
	if err := s.requireAdmin(); err != nil {
		return nil, err
	}
	return s.Store.Rules()
}

// Grant gives user (or "*") a level on a repository pattern (admin only).
func (s *Service) Grant(user, pattern string, lvl store.Level) error {
	if err := s.requireAdmin(); err != nil {
		return err
	}
	pattern = strings.TrimSuffix(pattern, ".git")
	if err := s.mutate(false, func() error { return s.Store.Grant(pattern, user, lvl) }); err != nil {
		return err
	}
	s.audit("grant target=%s pattern=%s level=%s", user, pattern, lvl)
	return nil
}

// Revoke removes the rule for user on pattern (admin only).
func (s *Service) Revoke(user, pattern string) error {
	if err := s.requireAdmin(); err != nil {
		return err
	}
	pattern = strings.TrimSuffix(pattern, ".git")
	if err := s.mutate(false, func() error { return s.Store.Revoke(pattern, user) }); err != nil {
		return err
	}
	s.audit("revoke target=%s pattern=%s", user, pattern)
	return nil
}
