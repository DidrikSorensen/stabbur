// Package store keeps stabbur's state as plain files under one root directory:
//
//	<root>/config            host=..., user=..., port=...
//	<root>/admins            one admin user name per line
//	<root>/access.conf       "<repo-pattern> <user|*> <read|write>" per line
//	<root>/users/<name>.keys public keys of a user, one per line
//	<root>/repos/<name>.git  bare repositories
//	<root>/.lock             flock(2) lock serialising changes
//
// Methods do not lock by themselves; callers that change state wrap the change
// in Update so that check-then-act sequences are atomic. Every file is replaced
// atomically, so plain reads never see half-written data.
package store

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/DidrikSorensen/stabbur/internal/names"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
)

// Level is an access level on a repository.
type Level int

const (
	None Level = iota
	Read
	Write
)

func (l Level) String() string {
	switch l {
	case Read:
		return "read"
	case Write:
		return "write"
	}
	return "none"
}

// ParseLevel parses "read" or "write".
func ParseLevel(s string) (Level, error) {
	switch s {
	case "read":
		return Read, nil
	case "write":
		return Write, nil
	}
	return None, fmt.Errorf("invalid level %q: use read or write", s)
}

// AllUsers is the user field of a rule that applies to every user.
const AllUsers = "*"

// Rule grants User (or every user) a Level on repositories matching Pattern.
type Rule struct {
	Pattern string
	User    string
	Level   Level
}

// Config is the content of <root>/config.
type Config struct {
	Host    string // host name in clone URLs
	SSHUser string // system user git connects as
	Port    int    // SSH port in clone URLs
}

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

var safePathRe = regexp.MustCompile(`^/[A-Za-z0-9/._-]+$`)

// Store is a stabbur data directory.
type Store struct {
	Root           string // data directory
	AuthorizedKeys string // authorized_keys file managed by SyncAuthorizedKeys
	Bin            string // absolute path of the stabbur binary used in forced commands
}

func (s *Store) path(p ...string) string {
	return filepath.Join(append([]string{s.Root}, p...)...)
}

// Init creates the directory layout and the config file (if missing).
func (s *Store) Init(cfg Config) error {
	for _, d := range []string{s.Root, s.path("users"), s.path("repos")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	if _, err := os.Stat(s.path("config")); errors.Is(err, fs.ErrNotExist) {
		return s.WriteConfig(cfg)
	}
	return nil
}

// Update runs fn while holding the exclusive lock.
func (s *Store) Update(fn func() error) error {
	f, err := os.OpenFile(s.path(".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// --- config -----------------------------------------------------------------

// LoadConfig reads <root>/config. Missing values get defaults.
func (s *Store) LoadConfig() (Config, error) {
	cfg := Config{Host: "localhost", SSHUser: "git", Port: 22}
	lines, err := s.readLines("config")
	if err != nil {
		return cfg, err
	}
	for _, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return cfg, fmt.Errorf("config: bad line %q", l)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "host":
			cfg.Host = v
		case "user":
			cfg.SSHUser = v
		case "port":
			p, err := strconv.Atoi(v)
			if err != nil || p < 1 || p > 65535 {
				return cfg, fmt.Errorf("config: bad port %q", v)
			}
			cfg.Port = p
		default:
			return cfg, fmt.Errorf("config: unknown key %q", k)
		}
	}
	return cfg, nil
}

// WriteConfig replaces <root>/config.
func (s *Store) WriteConfig(cfg Config) error {
	if cfg.SSHUser == "" {
		cfg.SSHUser = "git"
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	data := fmt.Sprintf("host=%s\nuser=%s\nport=%d\n", cfg.Host, cfg.SSHUser, cfg.Port)
	return writeFileAtomic(s.path("config"), []byte(data), 0o640)
}

// CloneURL returns the SSH clone URL of a repository.
func (c Config) CloneURL(repo string) string {
	if c.Port == 22 || c.Port == 0 {
		return fmt.Sprintf("%s@%s:%s.git", c.SSHUser, c.Host, repo)
	}
	return fmt.Sprintf("ssh://%s@%s:%d/%s.git", c.SSHUser, c.Host, c.Port, repo)
}

// --- users and keys -----------------------------------------------------------

// Users returns all user names, sorted.
func (s *Store) Users() ([]string, error) {
	entries, err := os.ReadDir(s.path("users"))
	if err != nil {
		return nil, err
	}
	var users []string
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".keys")
		if ok && e.Type().IsRegular() && names.ValidUser(name) == nil {
			users = append(users, name)
		}
	}
	sort.Strings(users)
	return users, nil
}

// UserExists reports whether the user exists.
func (s *Store) UserExists(name string) bool {
	if names.ValidUser(name) != nil {
		return false
	}
	fi, err := os.Stat(s.path("users", name+".keys"))
	return err == nil && fi.Mode().IsRegular()
}

// Keys returns the keys of a user.
func (s *Store) Keys(user string) ([]sshkey.Key, error) {
	if !s.UserExists(user) {
		return nil, fmt.Errorf("user %q: %w", user, ErrNotFound)
	}
	data, err := os.ReadFile(s.path("users", user+".keys"))
	if err != nil {
		return nil, err
	}
	keys, err := sshkey.ParseAll(string(data))
	if err != nil {
		return nil, fmt.Errorf("users/%s.keys: %w", user, err)
	}
	return keys, nil
}

func (s *Store) writeKeys(user string, keys []sshkey.Key) error {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k.String())
		b.WriteByte('\n')
	}
	return writeFileAtomic(s.path("users", user+".keys"), []byte(b.String()), 0o640)
}

// KeyOwner returns the user that owns key, or "".
func (s *Store) KeyOwner(key sshkey.Key) (string, error) {
	users, err := s.Users()
	if err != nil {
		return "", err
	}
	for _, u := range users {
		keys, err := s.Keys(u)
		if err != nil {
			return "", err
		}
		for _, k := range keys {
			if k.Equal(key) {
				return u, nil
			}
		}
	}
	return "", nil
}

func (s *Store) checkKeysFree(keys []sshkey.Key) error {
	for i, k := range keys {
		for _, o := range keys[:i] {
			if k.Equal(o) {
				return fmt.Errorf("key %s given twice", k.Fingerprint())
			}
		}
		owner, err := s.KeyOwner(k)
		if err != nil {
			return err
		}
		if owner != "" {
			return fmt.Errorf("key %s already belongs to %q (a key can belong to one user only)", k.Fingerprint(), owner)
		}
	}
	return nil
}

// AddUser creates a user with at least one key.
func (s *Store) AddUser(name string, keys []sshkey.Key) error {
	if err := names.ValidUser(name); err != nil {
		return err
	}
	if s.UserExists(name) {
		return fmt.Errorf("user %q: %w", name, ErrExists)
	}
	if len(keys) == 0 {
		return errors.New("a new user needs at least one public key")
	}
	if err := s.checkKeysFree(keys); err != nil {
		return err
	}
	return s.writeKeys(name, keys)
}

// RemoveUser deletes a user together with their rules and admin flag.
func (s *Store) RemoveUser(name string) error {
	if !s.UserExists(name) {
		return fmt.Errorf("user %q: %w", name, ErrNotFound)
	}
	if err := s.SetAdmin(name, false); err != nil {
		return err
	}
	if err := s.editRules(func(r Rule) bool { return r.User == name }, nil); err != nil {
		return err
	}
	return os.Remove(s.path("users", name+".keys"))
}

// AddKey adds a key to an existing user.
func (s *Store) AddKey(user string, key sshkey.Key) error {
	keys, err := s.Keys(user)
	if err != nil {
		return err
	}
	if err := s.checkKeysFree([]sshkey.Key{key}); err != nil {
		return err
	}
	return s.writeKeys(user, append(keys, key))
}

// RemoveKey removes the key with the given fingerprint. A user's last key
// cannot be removed; remove the user instead.
func (s *Store) RemoveKey(user, fingerprint string) error {
	keys, err := s.Keys(user)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(keys, func(k sshkey.Key) bool { return k.Fingerprint() == fingerprint })
	if i < 0 {
		return fmt.Errorf("key %s of %q: %w", fingerprint, user, ErrNotFound)
	}
	if len(keys) == 1 {
		return fmt.Errorf("cannot remove the last key of %q (remove the user instead)", user)
	}
	return s.writeKeys(user, slices.Delete(keys, i, i+1))
}

// --- admins -------------------------------------------------------------------

// Admins returns the admin user names, sorted.
func (s *Store) Admins() ([]string, error) {
	lines, err := s.readLines("admins")
	if err != nil {
		return nil, err
	}
	var admins []string
	for _, l := range lines {
		if err := names.ValidUser(l); err != nil {
			return nil, fmt.Errorf("admins: %w", err)
		}
		admins = append(admins, l)
	}
	sort.Strings(admins)
	return slices.Compact(admins), nil
}

// IsAdmin reports whether user is an admin. Errors count as "no".
func (s *Store) IsAdmin(user string) bool {
	admins, err := s.Admins()
	return err == nil && slices.Contains(admins, user) && s.UserExists(user)
}

// SetAdmin adds or removes user from the admins file.
func (s *Store) SetAdmin(user string, admin bool) error {
	admins, err := s.Admins()
	if err != nil {
		return err
	}
	has := slices.Contains(admins, user)
	switch {
	case admin && !has:
		if !s.UserExists(user) {
			return fmt.Errorf("user %q: %w", user, ErrNotFound)
		}
		admins = append(admins, user)
	case !admin && has:
		admins = slices.DeleteFunc(admins, func(a string) bool { return a == user })
	default:
		return nil
	}
	sort.Strings(admins)
	data := strings.Join(admins, "\n")
	if data != "" {
		data += "\n"
	}
	return writeFileAtomic(s.path("admins"), []byte(data), 0o640)
}

// --- access rules ---------------------------------------------------------------

// Rules parses access.conf. A broken file is an error, so access checks fail closed.
func (s *Store) Rules() ([]Rule, error) {
	lines, err := s.readLines("access.conf")
	if err != nil {
		return nil, err
	}
	rules := make([]Rule, 0, len(lines))
	for _, l := range lines {
		r, err := parseRule(l)
		if err != nil {
			return nil, fmt.Errorf("access.conf: %w", err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func parseRule(line string) (Rule, error) {
	f := strings.Fields(line)
	if len(f) != 3 {
		return Rule{}, fmt.Errorf("bad line %q (want \"<pattern> <user> <level>\")", line)
	}
	if err := names.ValidPattern(f[0]); err != nil {
		return Rule{}, err
	}
	if f[1] != AllUsers {
		if err := names.ValidUser(f[1]); err != nil {
			return Rule{}, err
		}
	}
	lvl, err := ParseLevel(f[2])
	if err != nil {
		return Rule{}, err
	}
	return Rule{Pattern: f[0], User: f[1], Level: lvl}, nil
}

func (r Rule) line() string { return fmt.Sprintf("%s %s %s", r.Pattern, r.User, r.Level) }

// Grant sets the level of user on pattern, replacing an existing rule for the
// same pattern and user. Comments in access.conf are kept.
func (s *Store) Grant(pattern, user string, lvl Level) error {
	if err := names.ValidPattern(pattern); err != nil {
		return err
	}
	if user != AllUsers && !s.UserExists(user) {
		return fmt.Errorf("user %q: %w", user, ErrNotFound)
	}
	if lvl != Read && lvl != Write {
		return errors.New("level must be read or write")
	}
	r := Rule{Pattern: pattern, User: user, Level: lvl}
	return s.editRules(func(o Rule) bool { return o.Pattern == pattern && o.User == user }, &r)
}

// Revoke removes the rule for pattern and user.
func (s *Store) Revoke(pattern, user string) error {
	found := false
	err := s.editRules(func(o Rule) bool {
		m := o.Pattern == pattern && o.User == user
		found = found || m
		return m
	}, nil)
	if err == nil && !found {
		return fmt.Errorf("rule %q for %q: %w", pattern, user, ErrNotFound)
	}
	return err
}

// editRules removes rules for which drop returns true and appends add (if not nil),
// keeping every other line of access.conf as it was.
func (s *Store) editRules(drop func(Rule) bool, add *Rule) error {
	raw, err := os.ReadFile(s.path("access.conf"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := s.Rules(); err != nil {
		return err // refuse to rewrite a file we cannot parse
	}
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") {
			if r, err := parseRule(t); err == nil && drop(r) {
				continue
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if add != nil {
		out.WriteString(add.line())
		out.WriteByte('\n')
	}
	return writeFileAtomic(s.path("access.conf"), out.Bytes(), 0o640)
}

// Level returns the effective level of user on repo. Admins have write on
// everything. Any error yields None (fail closed).
func (s *Store) Level(user, repo string) Level {
	if !s.UserExists(user) {
		return None
	}
	if s.IsAdmin(user) {
		return Write
	}
	rules, err := s.Rules()
	if err != nil {
		return None
	}
	best := None
	for _, r := range rules {
		if (r.User == user || r.User == AllUsers) && names.Match(r.Pattern, repo) && r.Level > best {
			best = r.Level
		}
	}
	return best
}

// --- repositories ------------------------------------------------------------------

// RepoPath returns the on-disk path of a canonical repository name.
func (s *Store) RepoPath(name string) string {
	return s.path("repos", filepath.FromSlash(name)+".git")
}

// RepoExists reports whether the repository exists.
func (s *Store) RepoExists(name string) bool {
	fi, err := os.Stat(filepath.Join(s.RepoPath(name), "HEAD"))
	return err == nil && fi.Mode().IsRegular()
}

// Repos returns all repository names, sorted.
func (s *Store) Repos() ([]string, error) {
	base := s.path("repos")
	var repos []string
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() || p == base {
			return nil
		}
		rel, err := filepath.Rel(base, p)
		if err != nil {
			return err
		}
		if name, ok := strings.CutSuffix(filepath.ToSlash(rel), ".git"); ok {
			if n, err := names.NormalizeRepo(name); err == nil && n == name {
				repos = append(repos, name)
			}
			return filepath.SkipDir
		}
		return nil
	})
	sort.Strings(repos)
	return repos, err
}

// CreateRepo creates an empty bare repository with "main" as default branch.
func (s *Store) CreateRepo(name string) error {
	n, err := names.NormalizeRepo(name)
	if err != nil {
		return err
	}
	if n != name {
		return fmt.Errorf("use the canonical name %q", n)
	}
	p := s.RepoPath(name)
	if _, err := os.Stat(p); err == nil {
		return fmt.Errorf("repository %q: %w", name, ErrExists)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	cmd := exec.Command("git", "init", "--quiet", "--bare", "--initial-branch=main", p)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git init: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// --- authorized_keys ---------------------------------------------------------------

// AuthorizedKeysHeader starts every file written by SyncAuthorizedKeys.
const AuthorizedKeysHeader = "# Managed by stabbur (stabbur sync-keys). Manual changes are overwritten.\n"

// SyncAuthorizedKeys regenerates the authorized_keys file from users/*.keys.
// Every key is bound to "stabbur serve <user>" so the user is known to stabbur.
func (s *Store) SyncAuthorizedKeys() error {
	if !safePathRe.MatchString(s.Bin) || !safePathRe.MatchString(s.Root) {
		return fmt.Errorf("binary path %q and root %q must be absolute and contain only [A-Za-z0-9/._-]", s.Bin, s.Root)
	}
	if s.AuthorizedKeys == "" {
		return errors.New("no authorized_keys path configured")
	}
	users, err := s.Users()
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(AuthorizedKeysHeader)
	for _, u := range users {
		keys, err := s.Keys(u)
		if err != nil {
			return err
		}
		for _, k := range keys {
			fmt.Fprintf(&b, "command=\"%s --root %s serve %s\",restrict,pty %s\n", s.Bin, s.Root, u, k)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.AuthorizedKeys), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(s.AuthorizedKeys, []byte(b.String()), 0o600)
}

// --- helpers -------------------------------------------------------------------------

// readLines returns the trimmed, non-empty, non-comment lines of a file in root.
// A missing file has no lines.
func (s *Store) readLines(name string) ([]string, error) {
	data, err := os.ReadFile(s.path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lines []string
	for l := range strings.SplitSeq(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
