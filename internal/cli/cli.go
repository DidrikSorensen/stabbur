// Package cli implements the stabbur commands. The same commands are available
// over SSH (ssh git@host <command>) and on the host (stabbur <command>).
package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/DidrikSorensen/stabbur/internal/service"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
	"github.com/DidrikSorensen/stabbur/internal/store"
)

const maxStdin = 64 * 1024

// Help is the command overview.
const Help = `stabbur — git hosting on plain git and SSH

Everyone:
  whoami                         who you are and whether you are admin
  repos                          repositories you can access
  repo info <name>               branches and clone URL of a repository
  key list                       your public keys
  key add [<key>]                add a key (argument or stdin)
  key rm <SHA256:fingerprint>    remove one of your keys
  help                           this text

Admins:
  repo create <name>             create an empty repository (e.g. ggid/api)
  user list                      all users
  user add <name> [<key>]        create a user (key as argument or stdin)
  user rm <name>                 delete a user, their keys and their rules
  admin add|rm <name>            give or take admin rights
  key list|add|rm -u <user> ...  manage someone else's keys
  access                         all access rules
  grant <user|*> <pattern> <read|write>
                                 pattern: name, "group/*" or "*"
  revoke <user|*> <pattern>

Run ssh -t with no command for the interactive interface.
`

// Run executes one command and returns the process exit code.
func Run(svc *service.Service, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if err := run(svc, args, stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "stabbur:", err)
		if errors.Is(err, errUsage) {
			fmt.Fprint(stderr, "\n", Help)
		}
		return 1
	}
	return 0
}

var errUsage = errors.New("usage error")

func usage(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, args...))
}

func run(svc *service.Service, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, Help)
		return nil
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprint(out, Help)
		return nil
	case "whoami":
		role := "user"
		if svc.IsAdmin() {
			role = "admin"
		}
		fmt.Fprintf(out, "%s (%s)\n", svc.Who(), role)
		return nil
	case "repos":
		return listRepos(svc, out)
	case "repo":
		return repoCmd(svc, rest, out)
	case "user":
		return userCmd(svc, rest, stdin, out)
	case "admin":
		if len(rest) != 2 || (rest[0] != "add" && rest[0] != "rm") {
			return usage("admin add|rm <name>")
		}
		if err := svc.SetAdmin(rest[1], rest[0] == "add"); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s is %sadmin\n", rest[1], map[bool]string{true: "now ", false: "no longer "}[rest[0] == "add"])
		return nil
	case "key", "keys":
		return keyCmd(svc, rest, stdin, out)
	case "access":
		return listRules(svc, out)
	case "grant":
		if len(rest) != 3 {
			return usage("grant <user|*> <pattern> <read|write>")
		}
		lvl, err := store.ParseLevel(rest[2])
		if err != nil {
			return err
		}
		if err := svc.Grant(rest[0], rest[1], lvl); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s has %s on %s\n", rest[0], lvl, rest[1])
		return nil
	case "revoke":
		if len(rest) != 2 {
			return usage("revoke <user|*> <pattern>")
		}
		if err := svc.Revoke(rest[0], rest[1]); err != nil {
			return err
		}
		fmt.Fprintf(out, "revoked %s on %s\n", rest[0], rest[1])
		return nil
	}
	return usage("unknown command %q", cmd)
}

func table(out io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
}

func listRepos(svc *service.Service, out io.Writer) error {
	repos, err := svc.Repos()
	if err != nil {
		return err
	}
	if len(repos) == 0 {
		fmt.Fprintln(out, "no repositories")
		return nil
	}
	w := table(out)
	fmt.Fprintln(w, "REPOSITORY\tACCESS\tCLONE URL")
	for _, r := range repos {
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.Name, r.Level, r.CloneURL)
	}
	return w.Flush()
}

func repoCmd(svc *service.Service, args []string, out io.Writer) error {
	if len(args) == 0 {
		return usage("repo list|info|create")
	}
	switch args[0] {
	case "list", "ls":
		return listRepos(svc, out)
	case "info", "show":
		if len(args) != 2 {
			return usage("repo info <name>")
		}
		info, err := svc.Repo(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s\n  access: %s\n  clone:  git clone %s\n  head:   %s\n", info.Name, info.Level, info.CloneURL, info.Head)
		if len(info.Branches) == 0 {
			fmt.Fprintln(out, "\n(empty repository)")
			return nil
		}
		fmt.Fprintln(out)
		w := table(out)
		fmt.Fprintln(w, "BRANCH\tCOMMIT\tWHEN\tSUBJECT")
		for _, b := range info.Branches {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", b.Name, b.Commit, b.When, b.Subject)
		}
		return w.Flush()
	case "create", "new":
		if len(args) != 2 {
			return usage("repo create <name>")
		}
		r, err := svc.CreateRepo(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "created %s\n  git clone %s\n", r.Name, r.CloneURL)
		return nil
	}
	return usage("unknown repo command %q", args[0])
}

func userCmd(svc *service.Service, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return usage("user list|add|rm")
	}
	switch args[0] {
	case "list", "ls":
		users, err := svc.Users()
		if err != nil {
			return err
		}
		w := table(out)
		fmt.Fprintln(w, "USER\tROLE\tKEYS")
		for _, u := range users {
			role := "user"
			if u.Admin {
				role = "admin"
			}
			fmt.Fprintf(w, "%s\t%s\t%d\n", u.Name, role, u.Keys)
		}
		return w.Flush()
	case "add":
		if len(args) < 2 {
			return usage("user add <name> [<key>]")
		}
		keys, err := readKeys(args[2:], stdin)
		if err != nil {
			return err
		}
		if err := svc.AddUser(args[1], keys); err != nil {
			return err
		}
		fmt.Fprintf(out, "created user %s with %d key(s)\n", args[1], len(keys))
		return nil
	case "rm", "remove", "delete":
		if len(args) != 2 {
			return usage("user rm <name>")
		}
		if err := svc.RemoveUser(args[1]); err != nil {
			return err
		}
		fmt.Fprintf(out, "removed user %s\n", args[1])
		return nil
	}
	return usage("unknown user command %q", args[0])
}

func keyCmd(svc *service.Service, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	sub, rest := args[0], args[1:]
	user := svc.Actor
	if len(rest) >= 2 && rest[0] == "-u" {
		user, rest = rest[1], rest[2:]
	}
	if user == "" {
		return usage("-u <user> is required on the host")
	}
	switch sub {
	case "list", "ls":
		keys, err := svc.Keys(user)
		if err != nil {
			return err
		}
		w := table(out)
		fmt.Fprintln(w, "FINGERPRINT\tTYPE\tCOMMENT")
		for _, k := range keys {
			fmt.Fprintf(w, "%s\t%s\t%s\n", k.Fingerprint(), k.Type, k.Comment)
		}
		return w.Flush()
	case "add":
		keys, err := readKeys(rest, stdin)
		if err != nil {
			return err
		}
		if err := svc.AddKeys(user, keys); err != nil {
			return err
		}
		for _, k := range keys {
			fmt.Fprintf(out, "added %s to %s\n", k.Fingerprint(), user)
		}
		return nil
	case "rm", "remove", "delete":
		if len(rest) != 1 {
			return usage("key rm [-u <user>] <SHA256:fingerprint>")
		}
		if err := svc.RemoveKey(user, rest[0]); err != nil {
			return err
		}
		fmt.Fprintf(out, "removed %s from %s\n", rest[0], user)
		return nil
	}
	return usage("unknown key command %q", sub)
}

// readKeys takes keys from the arguments (one key split over words) or, when
// there are none, from stdin (one key per line).
func readKeys(args []string, stdin io.Reader) ([]sshkey.Key, error) {
	if len(args) > 0 {
		k, err := sshkey.Parse(strings.Join(args, " "))
		if err != nil {
			return nil, err
		}
		return []sshkey.Key{k}, nil
	}
	if stdin == nil {
		return nil, errors.New("no key given")
	}
	data, err := io.ReadAll(io.LimitReader(stdin, maxStdin+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStdin {
		return nil, errors.New("too much input on stdin")
	}
	keys, err := sshkey.ParseAll(string(data))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no key given (pass it as an argument or on stdin)")
	}
	return keys, nil
}

func listRules(svc *service.Service, out io.Writer) error {
	rules, err := svc.Rules()
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		fmt.Fprintln(out, "no rules (only admins can access repositories)")
		return nil
	}
	w := table(out)
	fmt.Fprintln(w, "PATTERN\tUSER\tLEVEL")
	for _, r := range rules {
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.Pattern, r.User, r.Level)
	}
	return w.Flush()
}
