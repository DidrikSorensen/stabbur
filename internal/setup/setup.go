// Package setup is "stabbur setup": a guided installer that explains each
// step, asks before changing anything, and can be run again to change things.
package setup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DidrikSorensen/stabbur/internal/awssetup"
	"github.com/DidrikSorensen/stabbur/internal/backup"
	"github.com/DidrikSorensen/stabbur/internal/config"
	"github.com/DidrikSorensen/stabbur/internal/names"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
)

// Paths are the files setup writes.
type Paths struct {
	Config      string // stabbur.conf
	Credentials string // backup.env
	Bin         string // installed binary
	SSHDDropIn  string // sshd_config.d drop-in
	SystemdDir  string // where unit files go
}

// DefaultPaths returns the standard locations.
func DefaultPaths() Paths {
	return Paths{
		Config:      config.DefaultPath,
		Credentials: config.DefaultCredentials,
		Bin:         config.DefaultBin,
		SSHDDropIn:  "/etc/ssh/sshd_config.d/60-stabbur.conf",
		SystemdDir:  "/etc/systemd/system",
	}
}

// Options configure a run.
type Options struct {
	Paths Paths
	Self  string // path of the running binary
	// TestUpload checks a backup key; nil uses a real upload.
	TestUpload func(config.Backup, config.Credentials) (string, error)
}

type wizard struct {
	ui   *UI
	sys  System
	o    Options
	cfg  config.Config
	acct Account
}

// Run runs the wizard.
func Run(ui *UI, sys System, o Options) error {
	w := &wizard{ui: ui, sys: sys, o: o, cfg: config.Default()}
	steps := []struct {
		title string
		fn    func() error
	}{
		{"Install the stabbur program", w.installBinary},
		{"Server settings", w.settings},
		{"System user", w.systemUser},
		{"Directories and configuration file", w.writeConfig},
		{"First admin", w.firstAdmin},
		{"SSH server", w.sshd},
		{"Backup to S3", w.backup},
		{"Nightly backup", w.timer},
	}
	ui.Raw("stabbur setup\n\nEvery step explains what it will do and asks before changing anything.\n" +
		"You can run setup again at any time to check or change things.\n")
	for i, s := range steps {
		ui.Step(i+1, len(steps), s.title)
		if err := s.fn(); err != nil {
			return err
		}
	}
	w.summary()
	return nil
}

func (w *wizard) confirmOrAbort(q string) error {
	ok, err := w.ui.Confirm(q, true)
	if err != nil {
		return err
	}
	if !ok {
		return ErrAborted
	}
	return nil
}

// --- 1. binary ---------------------------------------------------------------

func (w *wizard) installBinary() error {
	dst := w.o.Paths.Bin
	self, err := filepath.EvalSymlinks(w.o.Self)
	if err != nil {
		return err
	}
	if cur, err := filepath.EvalSymlinks(dst); err == nil && cur == self {
		w.ui.OK("running from %s", dst)
		return nil
	}
	selfData, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, selfData) {
		w.ui.OK("%s is this version", dst)
		return nil
	}
	w.ui.Say("SSH keys run stabbur from a fixed path, so the program is installed as %s.", dst)
	if err := w.confirmOrAbort(fmt.Sprintf("Copy %s to %s?", self, dst)); err != nil {
		return err
	}
	if err := writeFile(w.sys, dst, selfData, 0o755, -1, -1); err != nil {
		return err
	}
	w.ui.OK("installed %s", dst)
	return nil
}

// --- 2. settings ---------------------------------------------------------------

var (
	hostRe    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
	sysUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

func (w *wizard) settings() error {
	if _, err := os.Stat(w.o.Paths.Config); err == nil {
		cfg, err := config.Load(w.o.Paths.Config)
		if err != nil {
			return fmt.Errorf("the existing configuration has a problem; fix or remove it first: %w", err)
		}
		w.cfg = cfg
		w.ui.OK("found %s; its values are the defaults below", w.o.Paths.Config)
	}
	var err error
	if w.cfg.Host == "" {
		w.cfg.Host = w.defaultHost()
	}
	if w.cfg.Host, err = w.ui.Ask("Host name people clone from", w.cfg.Host, func(s string) error {
		if !hostRe.MatchString(s) {
			return errors.New("not a valid host name")
		}
		return nil
	}); err != nil {
		return err
	}
	if w.cfg.Port, err = w.ui.AskInt("SSH port", w.cfg.Port, 1, 65535); err != nil {
		return err
	}
	if w.cfg.SSHUser, err = w.ui.Ask("System user git connects as", w.cfg.SSHUser, func(s string) error {
		if !sysUserRe.MatchString(s) {
			return errors.New("not a valid user name")
		}
		return nil
	}); err != nil {
		return err
	}
	w.cfg.DataDir, err = w.ui.Ask("Data directory (users, rules, repositories)", w.cfg.DataDir, func(s string) error {
		if !filepath.IsAbs(s) {
			return errors.New("use an absolute path")
		}
		return nil
	})
	return err
}

func (w *wizard) defaultHost() string {
	if out, err := w.sys.Run("", "hostname", "-f"); err == nil && hostRe.MatchString(strings.TrimSpace(out)) {
		return strings.TrimSpace(out)
	}
	h, _ := os.Hostname()
	return h
}

func (w *wizard) shortHost() string {
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(strings.ToLower(h), ".")
	h = regexp.MustCompile(`[^a-z0-9-]+`).ReplaceAllString(h, "-")
	if h = strings.Trim(h, "-"); h == "" {
		h = "server"
	}
	return h
}

// --- 3. system user ------------------------------------------------------------

func (w *wizard) systemUser() error {
	u := w.cfg.SSHUser
	acct, ok, err := w.sys.Account(u)
	if err != nil {
		return err
	}
	if !ok {
		w.ui.Say("Git clients log in as the system user %q. It gets:", u)
		w.ui.Say("  home %s, a locked password, and /bin/sh as shell.", w.cfg.DataDir)
		w.ui.Say("sshd runs stabbur through that shell; every key is bound to stabbur, so nobody gets a shell.")
		if err := w.confirmOrAbort(fmt.Sprintf("Create system user %q?", u)); err != nil {
			return err
		}
		if _, err := w.sys.Run("", "useradd", "--system", "--user-group", "--home-dir", w.cfg.DataDir,
			"--no-create-home", "--shell", "/bin/sh", u); err != nil {
			return err
		}
		if acct, ok, err = w.sys.Account(u); err != nil || !ok {
			return fmt.Errorf("user %q was not created: %v", u, err)
		}
		w.ui.OK("created user %s", u)
	} else {
		w.ui.OK("user %s exists (home %s, shell %s)", u, acct.Home, acct.Shell)
		switch filepath.Base(acct.Shell) {
		case "nologin", "false", "git-shell":
			w.ui.Warn("sshd runs stabbur through the login shell, which %s cannot do.", acct.Shell)
			if err := w.confirmOrAbort("Change the shell to /bin/sh?"); err != nil {
				return err
			}
			if _, err := w.sys.Run("", "usermod", "--shell", "/bin/sh", u); err != nil {
				return err
			}
			w.ui.OK("shell set to /bin/sh")
		}
		if out, err := w.sys.Run("", "passwd", "--status", u); err == nil {
			if f := strings.Fields(out); len(f) > 1 && f[1] == "P" {
				w.ui.Warn("%s has a usable password; with password logins it could get a shell.", u)
				if err := w.confirmOrAbort("Lock the password?"); err != nil {
					return err
				}
				if _, err := w.sys.Run("", "usermod", "--lock", u); err != nil {
					return err
				}
				w.ui.OK("password locked")
			}
		}
	}
	w.acct = acct
	w.cfg.AuthorizedKeys = filepath.Join(acct.Home, ".ssh", "authorized_keys")
	return nil
}

// --- 4. directories and config ---------------------------------------------------------

func (w *wizard) writeConfig() error {
	etc := filepath.Dir(w.o.Paths.Config)
	for _, d := range []struct {
		path     string
		uid, gid int
	}{
		{etc, 0, w.acct.GID},
		{w.cfg.DataDir, w.acct.UID, w.acct.GID},
		{w.acct.Home, w.acct.UID, w.acct.GID},
	} {
		if _, err := os.Stat(d.path); err == nil {
			continue
		}
		if err := os.MkdirAll(d.path, 0o750); err != nil {
			return err
		}
		if err := w.sys.Chown(d.path, d.uid, d.gid); err != nil {
			return err
		}
		w.ui.OK("created %s", d.path)
	}
	return w.saveConfig()
}

func (w *wizard) saveConfig() error {
	if err := w.cfg.Validate(); err != nil {
		return err
	}
	content := w.cfg.Render()
	if cur, err := os.ReadFile(w.o.Paths.Config); err == nil && string(cur) == content {
		w.ui.OK("%s is up to date", w.o.Paths.Config)
		return nil
	}
	w.ui.Block(content)
	if err := w.confirmOrAbort("Write " + w.o.Paths.Config + "?"); err != nil {
		return err
	}
	if err := writeFile(w.sys, w.o.Paths.Config, []byte(content), 0o640, 0, w.acct.GID); err != nil {
		return err
	}
	w.ui.OK("wrote %s", w.o.Paths.Config)
	return nil
}

// asGit runs stabbur as the git user with the configuration.
func (w *wizard) asGit(stdin string, args ...string) (string, error) {
	full := append([]string{"-u", w.cfg.SSHUser, "--", w.o.Paths.Bin, "--config", w.o.Paths.Config}, args...)
	return w.sys.Run(stdin, "runuser", full...)
}

// --- 5. first admin --------------------------------------------------------------

func (w *wizard) firstAdmin() error {
	keys, _ := filepath.Glob(filepath.Join(w.cfg.DataDir, "users", "*.keys"))
	if len(keys) > 0 {
		w.ui.OK("%d user(s) already exist; manage them with ssh %s or the stabbur command", len(keys), w.sshTarget())
		return nil
	}
	start, err := w.ui.Choose("There are no users yet. How do you want to start?", []string{
		"Create the first admin now",
		"Skip: I will restore users and repositories from a backup with \"stabbur restore\"",
	}, 0)
	if err != nil {
		return err
	}
	if start == 1 {
		w.ui.Say("After setup, run: sudo stabbur restore <backup.tar.gz | s3://bucket/key>")
		return nil
	}
	w.ui.Say("The first admin can create repositories, users and access rules over SSH.")
	def := os.Getenv("SUDO_USER")
	if names.ValidUser(def) != nil {
		def = "admin"
	}
	name, err := w.ui.Ask("Admin user name in stabbur", def, names.ValidUser)
	if err != nil {
		return err
	}
	key, err := w.pickKey()
	if err != nil {
		return err
	}
	if err := w.confirmOrAbort(fmt.Sprintf("Create admin %q with key %s?", name, key.Fingerprint())); err != nil {
		return err
	}
	out, err := w.asGit(key.String()+"\n", "init", "--admin", name)
	if err != nil {
		return err
	}
	w.ui.OK("%s", strings.TrimSpace(out))
	return nil
}

// pickKey offers the keys of the user who ran sudo, or a pasted key.
func (w *wizard) pickKey() (sshkey.Key, error) {
	var found []sshkey.Key
	var labels []string
	if su := os.Getenv("SUDO_USER"); su != "" {
		if acct, ok, _ := w.sys.Account(su); ok {
			files, _ := filepath.Glob(filepath.Join(acct.Home, ".ssh", "*.pub"))
			files = append([]string{filepath.Join(acct.Home, ".ssh", "authorized_keys")}, files...)
			for _, f := range files {
				data, err := os.ReadFile(f)
				if err != nil {
					continue
				}
				for l := range strings.SplitSeq(string(data), "\n") {
					k, err := sshkey.Parse(l)
					if err != nil || slices.ContainsFunc(found, k.Equal) {
						continue
					}
					found = append(found, k)
					labels = append(labels, fmt.Sprintf("%s %s (%s, from %s)", k.Type, k.Fingerprint(), k.Comment, f))
				}
			}
		}
	}
	if len(found) > 0 {
		i, err := w.ui.Choose("Which public key should the admin use?", append(labels, "Paste another key"), 0)
		if err != nil {
			return sshkey.Key{}, err
		}
		if i < len(found) {
			return found[i], nil
		}
	}
	var key sshkey.Key
	_, err := w.ui.Ask("Paste the admin's public key (ssh-ed25519 AAAA…)", "", func(s string) error {
		k, err := sshkey.Parse(s)
		key = k
		return err
	})
	return key, err
}

// --- 6. sshd ----------------------------------------------------------------------

func (w *wizard) sshd() error {
	probe := fmt.Sprintf("user=%s,host=localhost,addr=127.0.0.1", w.cfg.SSHUser)
	out, err := w.sys.Run("", "sshd", "-T", "-C", probe)
	if err != nil {
		w.ui.Warn("could not read the sshd configuration (%v); check by hand that %s may log in with keys", err, w.cfg.SSHUser)
		return nil
	}
	eff := parseSSHD(out)
	u, g := w.cfg.SSHUser, w.acct.Group
	path := w.o.Paths.SSHDDropIn
	old, oldErr := os.ReadFile(path)
	// sshd -T already includes what our own drop-in adds; leave that out when
	// deciding whether the Allow lines are needed, or a rerun would drop them.
	for _, l := range strings.Split(string(old), "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.EqualFold(f[0], "AllowUsers") && f[1] == u {
			eff["allowusers"] = removeOne(eff["allowusers"], u)
		} else if len(f) == 2 && strings.EqualFold(f[0], "AllowGroups") && f[1] == g {
			eff["allowgroups"] = removeOne(eff["allowgroups"], g)
		}
	}

	var lines []string
	lines = append(lines, `# Installed by "stabbur setup": lets git clients log in as `+u+` with their keys.`)
	if a := eff["allowusers"]; len(a) > 0 && !slices.Contains(a, u) && !slices.Contains(a, "*") {
		w.ui.Say("AllowUsers only lets %s log in; %s must be added (AllowUsers lines add up).", strings.Join(a, ", "), u)
		lines = append(lines, "AllowUsers "+u)
	}
	if a := eff["allowgroups"]; len(a) > 0 && !slices.Contains(a, g) && !slices.Contains(a, "*") {
		w.ui.Say("AllowGroups only lets %s log in; group %s must be added.", strings.Join(a, ", "), g)
		lines = append(lines, "AllowGroups "+g)
	}
	if slices.Contains(eff["denyusers"], u) || slices.Contains(eff["denygroups"], g) {
		w.ui.Warn("sshd's DenyUsers/DenyGroups blocks %s; remove it there by hand.", u)
	}
	if akf := strings.Join(eff["authorizedkeysfile"], " "); akf != "" && !strings.Contains(akf, ".ssh/authorized_keys") {
		w.ui.Warn("AuthorizedKeysFile is %q; stabbur writes ~%s/.ssh/authorized_keys", akf, u)
	}
	lines = append(lines,
		"Match User "+u,
		"    AcceptEnv GIT_PROTOCOL",
		"    PasswordAuthentication no",
		"    KbdInteractiveAuthentication no",
		"    AllowTcpForwarding no",
		"    AllowStreamLocalForwarding no",
		"    AllowAgentForwarding no",
		"    PermitTunnel no",
		"    X11Forwarding no",
	)
	content := strings.Join(lines, "\n") + "\n"
	if oldErr == nil && string(old) == content {
		w.ui.OK("%s is up to date", path)
		return nil
	}
	w.ui.Say("This drop-in only affects the %s user (apart from any Allow line above):", u)
	w.ui.Block(content)
	if err := w.confirmOrAbort("Install " + path + ", check it with sshd -t and reload sshd?"); err != nil {
		return err
	}
	if err := writeFile(w.sys, path, []byte(content), 0o644, 0, 0); err != nil {
		return err
	}
	if out, err := w.sys.Run("", "sshd", "-t"); err != nil {
		if oldErr == nil {
			_ = writeFile(w.sys, path, old, 0o644, 0, 0)
		} else {
			os.Remove(path)
		}
		return fmt.Errorf("sshd rejected the configuration, so it was rolled back: %s", strings.TrimSpace(out))
	}
	w.ui.OK("sshd -t accepts the configuration")
	if out, err := w.sys.Run("", "sshd", "-T", "-C", probe); err == nil {
		if a := parseSSHD(out)["allowusers"]; len(a) > 0 && !slices.Contains(a, u) && !slices.Contains(a, "*") {
			w.ui.Warn("sshd still does not list %s in AllowUsers; is %s included from sshd_config?", u, filepath.Dir(path))
		}
	}
	for _, unit := range []string{"ssh", "sshd"} {
		if _, err := w.sys.Run("", "systemctl", "is-active", "--quiet", unit); err == nil {
			if _, err := w.sys.Run("", "systemctl", "reload", unit); err != nil {
				return err
			}
			w.ui.OK("reloaded %s; existing sessions are not affected", unit)
			return nil
		}
	}
	w.ui.Say("sshd is not running as a service right now; the settings apply when it starts.")
	return nil
}

func removeOne(list []string, v string) []string {
	if i := slices.Index(list, v); i >= 0 {
		return slices.Delete(slices.Clone(list), i, i+1)
	}
	return list
}

// parseSSHD turns "sshd -T" output into key → values (repeated keys add up).
func parseSSHD(out string) map[string][]string {
	m := map[string][]string{}
	for l := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			k := strings.ToLower(f[0])
			m[k] = append(m[k], f[1:]...)
		}
	}
	return m
}

// --- 7. backup ----------------------------------------------------------------------

func (w *wizard) backup() error {
	if b := w.cfg.Backup; b.Enabled() {
		_, credErr := config.ReadCredentials(b.Credentials)
		where := "s3://" + b.Bucket
		if b.Endpoint != "" {
			where += " at " + b.Endpoint
		}
		if credErr != nil {
			w.ui.Warn("backups are set to go to %s, but the key is missing: %v", where, credErr)
		} else {
			w.ui.OK("backups go to %s (%s)", where, b.Region)
			keep, err := w.ui.Confirm("Keep this backup setup?", true)
			if err != nil || keep {
				return err
			}
		}
	}
	w.ui.Say("stabbur can back up the configuration, users, rules and every repository to S3 each night.")
	choice, err := w.ui.Choose("How should the backup storage be set up?", []string{
		"AWS, with a script you paste into AWS CloudShell in your browser (no AWS keys on this server)",
		"AWS, by logging in to IAM Identity Center (SSO) in your browser (no AWS keys on this server)",
		"Another S3-compatible service (MinIO, Hetzner, Backblaze, …): enter bucket and keys",
		"No backups for now",
	}, 0)
	if err != nil {
		return err
	}
	var b config.Backup
	var cred config.Credentials
	switch choice {
	case 0, 1:
		p, err := w.awsParams()
		if err != nil {
			return err
		}
		var res awssetup.Result
		if choice == 0 {
			res, err = w.cloudShell(p)
		} else {
			res, err = w.ssoDeploy(p)
		}
		if err != nil {
			return err
		}
		b = config.Backup{Bucket: res.Bucket, Region: res.Region, Stack: res.Stack}
		cred = config.Credentials{KeyID: res.KeyID, Secret: res.Secret}
	case 2:
		if b, cred, err = w.otherS3(); err != nil {
			return err
		}
	default:
		w.ui.Say("No backups. Run setup again to add them later.")
		w.cfg.Backup = config.Backup{}
		return w.saveConfig()
	}
	b.Credentials = w.o.Paths.Credentials

	test := w.o.TestUpload
	if test == nil {
		test = func(b config.Backup, c config.Credentials) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			return backup.NewS3(b, c).Test(ctx)
		}
	}
	key, err := test(b, cred)
	if err != nil {
		w.ui.Warn("test upload failed: %v", err)
		save, cerr := w.ui.Confirm("Save these backup settings anyway?", false)
		if cerr != nil {
			return cerr
		}
		if !save {
			w.ui.Say("Backup not configured. Run setup again to retry.")
			return nil
		}
	} else {
		w.ui.OK("test upload to s3://%s/%s worked", b.Bucket, key)
	}
	if err := writeFile(w.sys, w.o.Paths.Credentials, []byte(config.RenderCredentials(cred)), 0o640, 0, w.acct.GID); err != nil {
		return err
	}
	w.ui.OK("saved the key in %s (readable by root and %s only)", w.o.Paths.Credentials, w.cfg.SSHUser)
	w.cfg.Backup = b
	return w.saveConfig()
}

func (w *wizard) awsParams() (awssetup.Params, error) {
	p := awssetup.Params{RetentionDays: 90}
	var err error
	// Validate field by field with the others set to known-good values.
	probe := awssetup.Params{Stack: "s", Bucket: "bbb", Region: "eu-north-1", RetentionDays: 1}
	if p.Region, err = w.ui.Ask("AWS region for the bucket", "eu-north-1", func(s string) error {
		q := probe
		q.Region = s
		return q.Validate()
	}); err != nil {
		return p, err
	}
	suffix := make([]byte, 3)
	_, _ = rand.Read(suffix)
	defBucket := "stabbur-" + w.shortHost() + "-" + hex.EncodeToString(suffix)
	if p.Bucket, err = w.ui.Ask("New bucket name (must be unique in all of S3)", defBucket, func(s string) error {
		q := probe
		q.Bucket = s
		return q.Validate()
	}); err != nil {
		return p, err
	}
	if p.RetentionDays, err = w.ui.AskInt("Keep backups for how many days", 90, 1, 3650); err != nil {
		return p, err
	}
	p.Stack = "stabbur-backup-" + w.shortHost()
	if err := p.Validate(); err != nil {
		return p, err
	}
	w.ui.Say("This creates CloudFormation stack %s in %s with:", p.Stack, p.Region)
	w.ui.Say("  • bucket %s: private, encrypted, versioned; backups expire after %d days", p.Bucket, p.RetentionDays)
	w.ui.Say("  • an IAM user that can only upload to that bucket, and a key for it")
	w.ui.Say("Deleting the stack later removes the user; the bucket and its backups are kept.")
	return p, nil
}

func (w *wizard) cloudShell(p awssetup.Params) (awssetup.Result, error) {
	script, err := awssetup.CloudShellScript(p)
	if err != nil {
		return awssetup.Result{}, err
	}
	saved := filepath.Join(filepath.Dir(w.o.Paths.Config), "cloudshell-setup.sh")
	if err := writeFile(w.sys, saved, []byte(script), 0o640, 0, w.acct.GID); err != nil {
		return awssetup.Result{}, err
	}
	w.ui.Say("1. Open AWS CloudShell, logged in as someone who may create IAM users and buckets:")
	w.ui.Say("   https://%s.console.aws.amazon.com/cloudshell/home?region=%s", p.Region, p.Region)
	w.ui.Say("2. Paste the script between the lines below (also saved in %s).", saved)
	w.ui.Say("3. Paste the setup code it prints at the end back here.")
	w.ui.Raw("\n" + strings.Repeat("─", 72) + "\n" + script + strings.Repeat("─", 72) + "\n\n")
	var res awssetup.Result
	_, err = w.ui.Ask("Setup code", "", func(s string) error {
		r, err := awssetup.ParseCode(s)
		res = r
		return err
	})
	if err == nil {
		os.Remove(saved)
	}
	return res, err
}

func (w *wizard) ssoDeploy(p awssetup.Params) (awssetup.Result, error) {
	startURL, err := w.ui.Ask("IAM Identity Center start URL (https://…awsapps.com/start)", "", func(s string) error {
		if !strings.HasPrefix(s, "https://") {
			return errors.New("the start URL begins with https://")
		}
		return nil
	})
	if err != nil {
		return awssetup.Result{}, err
	}
	ssoRegion, err := w.ui.Ask("Region of IAM Identity Center", p.Region, nil)
	if err != nil {
		return awssetup.Result{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	sess, err := awssetup.DeviceLogin(ctx, startURL, ssoRegion, func(url, code string) {
		w.ui.Say("Open this link in your browser and approve the login:")
		w.ui.Say("  %s", url)
		w.ui.Say("The code shown there must be: %s", code)
		w.ui.Say("Waiting for approval …")
	})
	if err != nil {
		return awssetup.Result{}, err
	}
	w.ui.OK("logged in (the session is kept in memory only)")
	accounts, err := sess.Accounts(ctx)
	if err != nil || len(accounts) == 0 {
		return awssetup.Result{}, fmt.Errorf("no AWS accounts available to this login: %v", err)
	}
	ai := 0
	if len(accounts) > 1 {
		labels := make([]string, len(accounts))
		for i, a := range accounts {
			labels[i] = a.ID + "  " + a.Name
		}
		if ai, err = w.ui.Choose("Which AWS account?", labels, 0); err != nil {
			return awssetup.Result{}, err
		}
	}
	roles, err := sess.Roles(ctx, accounts[ai].ID)
	if err != nil || len(roles) == 0 {
		return awssetup.Result{}, fmt.Errorf("no roles available in account %s: %v", accounts[ai].ID, err)
	}
	ri := 0
	if len(roles) > 1 {
		if ri, err = w.ui.Choose("Which role (it must be allowed to create IAM users, buckets and stacks)?", roles, 0); err != nil {
			return awssetup.Result{}, err
		}
	}
	creds, err := sess.Credentials(ctx, accounts[ai].ID, roles[ri])
	if err != nil {
		return awssetup.Result{}, err
	}
	if err := w.confirmOrAbort(fmt.Sprintf("Create the stack in account %s as %s?", accounts[ai].ID, roles[ri])); err != nil {
		return awssetup.Result{}, err
	}
	res, err := awssetup.Deploy(ctx, creds, p, func(s string) { w.ui.Say("%s", s) })
	if err != nil {
		return res, err
	}
	w.ui.OK("stack %s is ready; the login credentials are now discarded", p.Stack)
	return res, nil
}

func (w *wizard) otherS3() (config.Backup, config.Credentials, error) {
	var b config.Backup
	var c config.Credentials
	var err error
	if b.Endpoint, err = w.ui.Ask("Endpoint URL (e.g. https://s3.example.com)", "", func(s string) error {
		if !strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://") {
			return errors.New("enter a URL starting with https://")
		}
		return nil
	}); err != nil {
		return b, c, err
	}
	if b.Region, err = w.ui.Ask("Region", "us-east-1", nil); err != nil {
		return b, c, err
	}
	if b.Bucket, err = w.ui.Ask("Bucket (must exist)", "", func(s string) error {
		q := config.Config{Host: "h", Port: 22, SSHUser: "git", DataDir: "/x",
			Backup: config.Backup{Bucket: s, Region: "r", Credentials: "/x"}}
		return q.Validate()
	}); err != nil {
		return b, c, err
	}
	if b.PathStyle, err = w.ui.Confirm("Use path-style URLs (needed by most non-AWS services)?", true); err != nil {
		return b, c, err
	}
	if b.Prefix, err = w.ui.Ask("Folder (prefix) in the bucket", w.shortHost(), nil); err != nil {
		return b, c, err
	}
	w.ui.Say("Use a key that can only upload (PutObject) to this bucket if the service allows it.")
	if c.KeyID, err = w.ui.Ask("Access key ID", "", nil); err != nil {
		return b, c, err
	}
	c.Secret, err = w.ui.Secret("Secret access key")
	return b, c, err
}

// --- 8. timer ------------------------------------------------------------------------

func (w *wizard) units() (service, timer string) {
	service = fmt.Sprintf(`[Unit]
Description=stabbur backup to S3
Documentation=https://github.com/DidrikSorensen/stabbur
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=%s
ExecStart=%s --config %s backup
Environment=TMPDIR=/var/tmp
Nice=10
IOSchedulingClass=idle
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%s
`, w.cfg.SSHUser, w.o.Paths.Bin, w.o.Paths.Config, w.cfg.DataDir)
	timer = `[Unit]
Description=Nightly stabbur backup

[Timer]
OnCalendar=*-*-* 03:00:00
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
`
	return service, timer
}

func (w *wizard) timer() error {
	svcPath := filepath.Join(w.o.Paths.SystemdDir, "stabbur-backup.service")
	tmrPath := filepath.Join(w.o.Paths.SystemdDir, "stabbur-backup.timer")
	if !w.cfg.Backup.Enabled() {
		w.ui.Say("No backup configured, so no timer.")
		return nil
	}
	svc, tmr := w.units()
	curSvc, _ := os.ReadFile(svcPath)
	curTmr, _ := os.ReadFile(tmrPath)
	_, activeErr := w.sys.Run("", "systemctl", "is-active", "--quiet", "stabbur-backup.timer")
	if string(curSvc) == svc && string(curTmr) == tmr && activeErr == nil {
		w.ui.OK("the nightly backup timer is installed and running")
	} else {
		w.ui.Say("A systemd timer runs \"stabbur backup\" as %s every night around 03:00:", w.cfg.SSHUser)
		w.ui.Block(svc + "\n" + tmr)
		if err := w.confirmOrAbort("Install and start the timer?"); err != nil {
			return err
		}
		if err := writeFile(w.sys, svcPath, []byte(svc), 0o644, 0, 0); err != nil {
			return err
		}
		if err := writeFile(w.sys, tmrPath, []byte(tmr), 0o644, 0, 0); err != nil {
			return err
		}
		if _, err := w.sys.Run("", "systemctl", "daemon-reload"); err != nil {
			return err
		}
		if _, err := w.sys.Run("", "systemctl", "enable", "--now", "stabbur-backup.timer"); err != nil {
			return err
		}
		w.ui.OK("timer enabled (see: systemctl list-timers stabbur-backup.timer)")
	}
	now, err := w.ui.Confirm("Run a backup now to check that it works?", true)
	if err != nil || !now {
		return err
	}
	out, err := w.asGit("", "backup")
	if err != nil {
		w.ui.Warn("backup failed: %v", err)
		return nil
	}
	w.ui.OK("%s", strings.TrimSpace(out))
	return nil
}

// --- summary ----------------------------------------------------------------------------

func (w *wizard) sshTarget() string {
	if w.cfg.Port != 22 {
		return fmt.Sprintf("-p %d %s@%s", w.cfg.Port, w.cfg.SSHUser, w.cfg.Host)
	}
	return w.cfg.SSHUser + "@" + w.cfg.Host
}

func (w *wizard) summary() {
	t := w.sshTarget()
	w.ui.Raw(fmt.Sprintf(`
Done. From your own machine:

  ssh %[1]s                      the terminal interface
  ssh %[1]s repo create my-repo  create a repository
  ssh %[1]s user add alice < alice.pub
  ssh %[1]s grant alice my-repo write

Make sure %[2]s points to this server in DNS.
`, t, w.cfg.Host))
}
