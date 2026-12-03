// Package gitcmd recognises the commands git runs over SSH and splits other
// command lines into words.
package gitcmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/DidrikSorensen/stabbur/internal/names"
)

// Cmd is a git transport command.
type Cmd struct {
	Service string // "upload-pack", "upload-archive" or "receive-pack"
	Repo    string // canonical repository name
}

// Write reports whether the command changes the repository.
func (c Cmd) Write() bool { return c.Service == "receive-pack" }

var services = []string{"upload-pack", "upload-archive", "receive-pack"}

// Parse inspects SSH_ORIGINAL_COMMAND. isGit is false when the line is not a
// git transport command at all (it may then be a stabbur command); err is set
// when it is a git command with an unacceptable argument.
//
// Git sends  git-upload-pack 'infra.git'  (scp-style URL) or
// git-upload-pack '/infra.git'  (ssh:// URL); old clients use "git upload-pack".
func Parse(line string) (cmd Cmd, isGit bool, err error) {
	line = strings.TrimSpace(line)
	for _, svc := range services {
		for _, prefix := range []string{"git-" + svc + " ", "git " + svc + " "} {
			arg, ok := strings.CutPrefix(line, prefix)
			if !ok {
				continue
			}
			repo, err := parseArg(strings.TrimSpace(arg))
			if err != nil {
				return Cmd{}, true, err
			}
			return Cmd{Service: svc, Repo: repo}, true, nil
		}
	}
	return Cmd{}, false, nil
}

func parseArg(arg string) (string, error) {
	if len(arg) >= 2 && arg[0] == '\'' && arg[len(arg)-1] == '\'' {
		arg = arg[1 : len(arg)-1]
	}
	if strings.ContainsAny(arg, "'\"\\ \t\n$`;&|<>~") {
		return "", fmt.Errorf("invalid repository path %q", arg)
	}
	return names.NormalizeRepo(arg)
}

// Split splits a command line into words with shell-like quoting:
// single quotes, double quotes (with \" and \\) and backslash escapes.
func Split(s string) ([]string, error) {
	var (
		words   []string
		cur     strings.Builder
		inWord  bool
		quote   rune
		escaped bool
	)
	for _, c := range s {
		switch {
		case escaped:
			cur.WriteRune(c)
			escaped = false
		case quote == '\'':
			if c == '\'' {
				quote = 0
			} else {
				cur.WriteRune(c)
			}
		case quote == '"':
			switch c {
			case '"':
				quote = 0
			case '\\':
				escaped = true
			default:
				cur.WriteRune(c)
			}
		case c == '\\':
			escaped, inWord = true, true
		case c == '\'' || c == '"':
			quote, inWord = c, true
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(c)
			inWord = true
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("unterminated quote or escape")
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}
