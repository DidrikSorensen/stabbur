// Command stabbur is git hosting on top of plain git and OpenSSH.
//
// On the host (run as the git user):
//
//	stabbur init --host git.example.com --admin alice < alice.pub
//	stabbur <command>           same commands as over SSH, with full rights
//	stabbur sync-keys           rebuild ~/.ssh/authorized_keys
//
// From authorized_keys (forced command, one per key):
//
//	stabbur --root /srv/stabbur serve <user>
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/DidrikSorensen/stabbur/internal/cli"
	"github.com/DidrikSorensen/stabbur/internal/gitcmd"
	"github.com/DidrikSorensen/stabbur/internal/names"
	"github.com/DidrikSorensen/stabbur/internal/service"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
	"github.com/DidrikSorensen/stabbur/internal/store"
	"github.com/DidrikSorensen/stabbur/internal/tui"
)

const defaultRoot = "/srv/stabbur"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("stabbur", flag.ContinueOnError)
	root := fs.String("root", envOr("STABBUR_ROOT", defaultRoot), "data directory")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: stabbur [--root DIR] <command>\n\nHost-only commands:\n"+
			"  init --host NAME --admin USER [--port N] [--user git]   (admin key on stdin)\n"+
			"  sync-keys\n  serve <user>   (used by authorized_keys)\n\n%s", cli.Help)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := newStore(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stabbur:", err)
		return 1
	}
	rest := fs.Args()
	if len(rest) > 0 {
		switch rest[0] {
		case "serve":
			return serve(st, rest[1:])
		case "init":
			return initCmd(st, rest[1:])
		case "sync-keys":
			if err := st.Update(st.SyncAuthorizedKeys); err != nil {
				fmt.Fprintln(os.Stderr, "stabbur:", err)
				return 1
			}
			fmt.Println("wrote", st.AuthorizedKeys)
			return 0
		}
	}
	svc := &service.Service{Store: st, Local: true, Audit: auditLogger()}
	if len(rest) == 0 && isTerminal(os.Stdin) {
		return runTUI(svc)
	}
	return cli.Run(svc, rest, os.Stdin, os.Stdout, os.Stderr)
}

func newStore(root string) (*store.Store, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	bin := os.Getenv("STABBUR_BIN")
	if bin == "" {
		if bin, err = os.Executable(); err != nil {
			return nil, err
		}
		if bin, err = filepath.EvalSymlinks(bin); err != nil {
			return nil, err
		}
	}
	ak := os.Getenv("STABBUR_AUTHORIZED_KEYS")
	if ak == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		ak = filepath.Join(home, ".ssh", "authorized_keys")
	}
	return &store.Store{Root: root, Bin: bin, AuthorizedKeys: ak}, nil
}

// serve is the forced command for every key. The user name comes from
// authorized_keys, never from the client.
func serve(st *store.Store, args []string) int {
	if len(args) != 1 || names.ValidUser(args[0]) != nil {
		fmt.Fprintln(os.Stderr, "stabbur: serve needs exactly one valid user name")
		return 1
	}
	user := args[0]
	audit := auditLogger()
	if !st.UserExists(user) { // key left in a stale authorized_keys
		audit("user=" + user + " result=unknown-user")
		fmt.Fprintln(os.Stderr, "stabbur: access denied")
		return 1
	}
	svc := &service.Service{Store: st, Actor: user, Audit: audit}
	line := os.Getenv("SSH_ORIGINAL_COMMAND")

	cmd, isGit, err := gitcmd.Parse(line)
	if isGit {
		if err != nil {
			fmt.Fprintln(os.Stderr, "stabbur:", err)
			return 1
		}
		path, err := svc.AuthorizeGit(cmd.Repo, cmd.Write())
		if err != nil {
			fmt.Fprintln(os.Stderr, "stabbur:", err)
			return 1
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
		fmt.Fprintln(os.Stderr, "stabbur:", err)
		return 1
	}
	return cli.Run(svc, words, os.Stdin, os.Stdout, os.Stderr)
}

// execGit replaces this process with git-<service>, so stabbur is not in the
// data path at all.
func execGit(cmd gitcmd.Cmd, repoPath, user string) int {
	gitBin, err := lookPath("git")
	if err != nil {
		fmt.Fprintln(os.Stderr, "stabbur: git not found")
		return 1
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
	fmt.Fprintln(os.Stderr, "stabbur: exec git:", err)
	return 1
}

func lookPath(name string) (string, error) {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			if filepath.IsAbs(p) {
				return p, nil
			}
		}
	}
	return "", errors.New("not found")
}

func initCmd(st *store.Store, args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	host := fs.String("host", "", "host name used in clone URLs (required)")
	admin := fs.String("admin", "", "name of the first admin (required; public key on stdin)")
	port := fs.Int("port", 22, "SSH port used in clone URLs")
	sshUser := fs.String("user", "git", "system user git connects as")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *host == "" || *admin == "" {
		fmt.Fprintln(os.Stderr, "stabbur: init needs --host and --admin (and the admin's public key on stdin)")
		return 2
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
	if err != nil {
		fmt.Fprintln(os.Stderr, "stabbur:", err)
		return 1
	}
	keys, err := sshkey.ParseAll(string(data))
	if err == nil && len(keys) == 0 {
		err = errors.New("no public key on stdin")
	}
	if err == nil {
		err = st.Init(store.Config{Host: *host, SSHUser: *sshUser, Port: *port})
	}
	if err == nil {
		err = st.Update(func() error {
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
		fmt.Fprintln(os.Stderr, "stabbur:", err)
		return 1
	}
	fmt.Printf("initialised %s with admin %s; wrote %s\n", st.Root, *admin, st.AuthorizedKeys)
	return 0
}

func runTUI(svc *service.Service) int {
	if err := tui.Run(svc); err != nil {
		fmt.Fprintln(os.Stderr, "stabbur:", err)
		return 1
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
