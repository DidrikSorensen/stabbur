// Command stabbur is git hosting on top of plain git and OpenSSH.
//
//	sudo stabbur setup            guided installation (run again to change things)
//	stabbur <command>             same commands as over SSH, with full rights
//	stabbur backup                archive everything and upload it to S3
//	stabbur restore FILE|s3://…   rebuild users, rules and repositories from a backup
//	stabbur serve <user>          the forced command in authorized_keys
//
// Commands that touch the data switch to the git user automatically when run as root.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/DidrikSorensen/stabbur/internal/backup"
	"github.com/DidrikSorensen/stabbur/internal/cli"
	"github.com/DidrikSorensen/stabbur/internal/config"
	"github.com/DidrikSorensen/stabbur/internal/gitcmd"
	"github.com/DidrikSorensen/stabbur/internal/names"
	"github.com/DidrikSorensen/stabbur/internal/service"
	"github.com/DidrikSorensen/stabbur/internal/setup"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
	"github.com/DidrikSorensen/stabbur/internal/store"
	"github.com/DidrikSorensen/stabbur/internal/tui"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

const usageText = `usage: stabbur [--config FILE] <command>

Server commands:
  setup                          guided installation; run as root, again to change things
  backup [--output FILE]         archive config, users, rules and repositories; upload to S3
  restore [--force] FILE|-|s3://bucket/key
                                 rebuild from a backup (s3:// reads AWS_ACCESS_KEY_ID etc.
                                 from the environment)
  init --admin NAME              create the data directory and first admin (key on stdin)
  sync-keys                      rebuild authorized_keys from users/*.keys
  version

`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("stabbur", flag.ContinueOnError)
	configPath := fs.String("config", envOr("STABBUR_CONFIG", config.DefaultPath), "configuration file")
	fs.Usage = func() { fmt.Fprint(os.Stderr, usageText, cli.Help) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	cmd := ""
	if len(rest) > 0 {
		cmd = rest[0]
	}
	switch cmd {
	case "version", "--version":
		fmt.Println("stabbur", version)
		return 0
	case "setup":
		return setupCmd(*configPath)
	}

	abs, err := filepath.Abs(*configPath)
	if err != nil {
		return fail(err)
	}
	cfg, err := config.Load(abs)
	if errors.Is(err, os.ErrNotExist) {
		return fail(fmt.Errorf("no configuration at %s; run \"sudo stabbur setup\" first", abs))
	}
	if err != nil {
		return fail(err)
	}

	if os.Geteuid() == 0 && cmd != "serve" {
		return asServiceUser(cfg, abs, args, rest)
	}

	st, err := newStore(cfg, abs)
	if err != nil {
		return fail(err)
	}
	switch cmd {
	case "serve":
		return serve(st, rest[1:])
	case "init":
		return initCmd(st, rest[1:])
	case "sync-keys":
		if err := st.Update(st.SyncAuthorizedKeys); err != nil {
			return fail(err)
		}
		fmt.Println("wrote", st.AuthorizedKeys)
		return 0
	case "backup":
		return backupCmd(st, cfg, abs, rest[1:])
	case "restore":
		return restoreCmd(st, cfg, rest[1:])
	}
	svc := &service.Service{Store: st, Local: true, Audit: auditLogger()}
	if len(rest) == 0 && isTerminal(os.Stdin) {
		return runTUI(svc)
	}
	return cli.Run(svc, rest, os.Stdin, os.Stdout, os.Stderr)
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "stabbur:", err)
	return 1
}

func newStore(cfg config.Config, configPath string) (*store.Store, error) {
	bin := os.Getenv("STABBUR_BIN")
	if bin == "" {
		var err error
		if bin, err = os.Executable(); err != nil {
			return nil, err
		}
		if bin, err = filepath.EvalSymlinks(bin); err != nil {
			return nil, err
		}
	}
	ak := cfg.AuthorizedKeys
	if ak == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		ak = filepath.Join(home, ".ssh", "authorized_keys")
	}
	st := &store.Store{
		Root:           cfg.DataDir,
		AuthorizedKeys: ak,
		Bin:            bin,
		Server:         store.Config{Host: cfg.Host, SSHUser: cfg.SSHUser, Port: cfg.Port},
	}
	if configPath != config.DefaultPath {
		st.ConfigPath = configPath
	}
	return st, nil
}

// asServiceUser re-runs the command as the git user so that every file in the
// data directory keeps the right owner. restore reads its input as root first,
// because the archive may be somewhere the git user cannot read.
func asServiceUser(cfg config.Config, configPath string, args, rest []string) int {
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	runuser, err := exec.LookPath("runuser")
	if err != nil {
		return fail(errors.New("run this as the " + cfg.SSHUser + " user (runuser not found)"))
	}
	if len(rest) > 0 && rest[0] == "restore" {
		return restoreAsRoot(cfg, configPath, self, runuser, rest[1:])
	}
	argv := append([]string{"runuser", "-u", cfg.SSHUser, "--", self, "--config", configPath}, stripConfigFlag(args)...)
	err = syscall.Exec(runuser, argv, os.Environ())
	return fail(err)
}

func stripConfigFlag(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-config":
			i++
		case strings.HasPrefix(a, "--config=") || strings.HasPrefix(a, "-config="):
		default:
			out = append(out, a)
		}
	}
	return out
}

func restoreAsRoot(cfg config.Config, configPath, self, runuser string, args []string) int {
	force, src, err := parseRestoreArgs(args)
	if err != nil {
		return fail(err)
	}
	file, cleanup, err := fetchArchive(cfg, src)
	if err != nil {
		return fail(err)
	}
	defer cleanup()
	in, err := os.Open(file)
	if err != nil {
		return fail(err)
	}
	defer in.Close()
	childArgs := []string{"-u", cfg.SSHUser, "--", self, "--config", configPath, "restore"}
	if force {
		childArgs = append(childArgs, "--force")
	}
	cmd := exec.Command(runuser, append(childArgs, "-")...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		return fail(err)
	}
	return 0
}

// --- serve ------------------------------------------------------------------------

// serve is the forced command for every key. The user name comes from
// authorized_keys, never from the client.
func serve(st *store.Store, args []string) int {
	if len(args) != 1 || names.ValidUser(args[0]) != nil {
		return fail(errors.New("serve needs exactly one valid user name"))
	}
	user := args[0]
	audit := auditLogger()
	if !st.UserExists(user) { // key left in a stale authorized_keys
		audit("user=" + user + " result=unknown-user")
		return fail(errors.New("access denied"))
	}
	svc := &service.Service{Store: st, Actor: user, Audit: audit}
	line := os.Getenv("SSH_ORIGINAL_COMMAND")

	cmd, isGit, err := gitcmd.Parse(line)
	if isGit {
		if err != nil {
			return fail(err)
		}
		path, err := svc.AuthorizeGit(cmd.Repo, cmd.Write())
		if err != nil {
			return fail(err)
		}
		return execGit(cmd, path, user)
	}

	if strings.TrimSpace(line) == "" {
		if isTerminal(os.Stdin) {
			return runTUI(svc)
		}
		fmt.Fprintf(os.Stderr, "Hi %s! stabbur has no shell. Use ssh -t for the interactive interface, or:\n\n%s", user, cli.Help)
		return 0
	}
	words, err := gitcmd.Split(line)
	if err != nil {
		return fail(err)
	}
	return cli.Run(svc, words, os.Stdin, os.Stdout, os.Stderr)
}

// execGit replaces this process with git-<service>, so stabbur is not in the
// data path at all.
func execGit(cmd gitcmd.Cmd, repoPath, user string) int {
	gitBin, err := exec.LookPath("git")
	if err != nil || !filepath.IsAbs(gitBin) {
		return fail(errors.New("git not found"))
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"STABBUR_USER=" + user,
		"STABBUR_REPO=" + cmd.Repo,
	}
	if p := os.Getenv("GIT_PROTOCOL"); p != "" && !strings.ContainsAny(p, "\n\x00") {
		env = append(env, "GIT_PROTOCOL="+p)
	}
	err = syscall.Exec(gitBin, []string{"git", cmd.Service, repoPath}, env)
	return fail(fmt.Errorf("exec git: %w", err))
}

// --- init -------------------------------------------------------------------------

func initCmd(st *store.Store, args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	admin := fs.String("admin", "", "name of the first admin (public key on stdin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *admin == "" {
		return fail(errors.New("init needs --admin NAME and the admin's public key on stdin"))
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
	if err != nil {
		return fail(err)
	}
	keys, err := sshkey.ParseAll(string(data))
	if err == nil && len(keys) == 0 {
		err = errors.New("no public key on stdin")
	}
	if err == nil {
		err = st.Init()
	}
	if err == nil {
		err = st.Update(func() error {
			if users, err := st.Users(); err != nil || len(users) > 0 {
				return errors.Join(err, errors.New("there are already users; use \"stabbur user add\""))
			}
			if err := st.AddUser(*admin, keys); err != nil {
				return err
			}
			if err := st.SetAdmin(*admin, true); err != nil {
				return err
			}
			return st.SyncAuthorizedKeys()
		})
	}
	if err != nil {
		return fail(err)
	}
	fmt.Printf("created admin %s in %s; wrote %s\n", *admin, st.Root, st.AuthorizedKeys)
	return 0
}

// --- setup ------------------------------------------------------------------------

func setupCmd(configPath string) int {
	if os.Geteuid() != 0 {
		return fail(errors.New("setup creates a system user and changes sshd; run it with sudo"))
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	paths := setup.DefaultPaths()
	if configPath != "" {
		paths.Config = configPath
	}
	ui := setup.NewUI(os.Stdin, os.Stdout)
	if err := setup.Run(ui, setup.OS{}, setup.Options{Paths: paths, Self: self}); err != nil {
		if errors.Is(err, setup.ErrAborted) {
			fmt.Fprintln(os.Stderr, "\n"+err.Error())
			return 1
		}
		return fail(err)
	}
	return 0
}

// --- backup and restore -------------------------------------------------------------

func backupCmd(st *store.Store, cfg config.Config, configPath string, args []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	output := fs.String("output", "", "write the archive to this file instead of uploading it")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *output == "" && !cfg.Backup.Enabled() {
		return fail(errors.New("no [backup] in the configuration; run \"sudo stabbur setup\" or use --output FILE"))
	}
	host, _ := os.Hostname()
	file := *output
	if file == "" {
		tmp, err := os.CreateTemp("", "stabbur-*.tar.gz")
		if err != nil {
			return fail(err)
		}
		tmp.Close()
		file = tmp.Name()
		defer os.Remove(file)
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(err)
	}
	m, err := backup.Create(st, f, backup.Options{Host: host, Version: version, ConfigFile: configPath})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fail(err)
	}
	fi, _ := os.Stat(file)
	summary := fmt.Sprintf("%d repositories, %d state files, %s", len(m.Repos), len(m.StateList), humanSize(fi.Size()))
	if *output != "" {
		fmt.Printf("wrote %s (%s)\n", file, summary)
		return 0
	}
	cred, err := config.ReadCredentials(cfg.Backup.Credentials)
	if err != nil {
		return fail(err)
	}
	s3 := backup.NewS3(cfg.Backup, cred)
	key := s3.Key(m.Created)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	sum, err := s3.Upload(ctx, key, file)
	if err != nil {
		return fail(err)
	}
	fmt.Printf("uploaded s3://%s/%s (%s, sha256 %s)\n", cfg.Backup.Bucket, key, summary, sum[:12])
	if a := auditLogger(); a != nil {
		a(fmt.Sprintf("backup key=%s repos=%d size=%d", key, len(m.Repos), fi.Size()))
	}
	return 0
}

func parseRestoreArgs(args []string) (force bool, src string, err error) {
	for _, a := range args {
		switch {
		case a == "--force":
			force = true
		case src == "":
			src = a
		default:
			return false, "", errors.New("usage: stabbur restore [--force] FILE|-|s3://bucket/key")
		}
	}
	if src == "" {
		return false, "", errors.New("usage: stabbur restore [--force] FILE|-|s3://bucket/key")
	}
	return force, src, nil
}

// fetchArchive returns a local file for src, downloading s3:// URLs.
func fetchArchive(cfg config.Config, src string) (string, func(), error) {
	noop := func() {}
	if !strings.HasPrefix(src, "s3://") {
		return src, noop, nil
	}
	cred := config.Credentials{KeyID: os.Getenv("AWS_ACCESS_KEY_ID"), Secret: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
	if cred.KeyID == "" || cred.Secret == "" {
		return "", noop, errors.New("restoring from S3 needs a key that can read the bucket in AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (the backup key can only upload)")
	}
	b := cfg.Backup
	if r := envOr("AWS_REGION", os.Getenv("AWS_DEFAULT_REGION")); r != "" {
		b.Region = r
	}
	if b.Region == "" {
		return "", noop, errors.New("set AWS_REGION")
	}
	dir, err := os.MkdirTemp("", "stabbur-restore-")
	if err != nil {
		return "", noop, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	file := filepath.Join(dir, "archive.tar.gz")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	fmt.Fprintln(os.Stderr, "downloading", src, "…")
	if err := backup.Download(ctx, b, cred, src, file); err != nil {
		cleanup()
		return "", noop, err
	}
	return file, cleanup, nil
}

func restoreCmd(st *store.Store, cfg config.Config, args []string) int {
	force, src, err := parseRestoreArgs(args)
	if err != nil {
		return fail(err)
	}
	var in io.Reader = os.Stdin
	if src != "-" {
		file, cleanup, err := fetchArchive(cfg, src)
		if err != nil {
			return fail(err)
		}
		defer cleanup()
		f, err := os.Open(file)
		if err != nil {
			return fail(err)
		}
		defer f.Close()
		in = f
	}
	res, err := backup.Restore(st, in, force, "")
	if err != nil {
		return fail(err)
	}
	m := res.Manifest
	fmt.Printf("restored %d repositories and %d state files from a backup of %s taken %s\n",
		len(m.Repos), len(m.StateList), m.Host, m.Created.Format(time.RFC3339))
	if len(res.Config) > 0 {
		saved := filepath.Join(st.Root, "stabbur.conf.from-backup")
		if err := os.WriteFile(saved, res.Config, 0o640); err == nil {
			fmt.Printf("the backed-up configuration is in %s; compare it with your current one\n", saved)
		}
	}
	return 0
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// --- helpers ------------------------------------------------------------------------

func runTUI(svc *service.Service) int {
	if err := tui.Run(svc); err != nil {
		return fail(err)
	}
	return 0
}

// auditLogger sends audit lines to syslog (the journal on the host). Logging
// must never block access, so failures are ignored. STABBUR_NO_SYSLOG=1 turns
// it off (used by the tests; sshd does not pass client environment through).
func auditLogger() func(string) {
	noop := func(string) {}
	if os.Getenv("STABBUR_NO_SYSLOG") == "1" {
		return noop
	}
	w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, "stabbur")
	if err != nil {
		return noop
	}
	return func(msg string) {
		if ip, _, ok := strings.Cut(os.Getenv("SSH_CONNECTION"), " "); ok {
			msg += " from=" + ip
		}
		_ = w.Info(msg)
	}
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
