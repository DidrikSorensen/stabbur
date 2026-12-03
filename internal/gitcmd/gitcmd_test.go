package gitcmd

import (
	"slices"
	"testing"
)

func TestParseGit(t *testing.T) {
	ok := []struct {
		line, svc, repo string
		write           bool
	}{
		{"git-upload-pack 'infra.git'", "upload-pack", "infra", false},
		{"git-upload-pack '/infra.git'", "upload-pack", "infra", false},
		{"git-receive-pack 'ggid/api.git'", "receive-pack", "ggid/api", true},
		{"git-upload-archive 'infra'", "upload-archive", "infra", false},
		{"git upload-pack 'infra.git'", "upload-pack", "infra", false},
		{"git-receive-pack infra.git", "receive-pack", "infra", true},
	}
	for _, c := range ok {
		cmd, isGit, err := Parse(c.line)
		if !isGit || err != nil || cmd.Service != c.svc || cmd.Repo != c.repo || cmd.Write() != c.write {
			t.Errorf("Parse(%q) = %+v, %v, %v", c.line, cmd, isGit, err)
		}
	}
	bad := []string{
		"git-upload-pack '../etc/passwd'",
		"git-upload-pack 'infra.git'; rm -rf /",
		"git-upload-pack 'infra.git' 'other.git'",
		"git-upload-pack '~/infra.git'",
		"git-upload-pack '$(id)'",
		"git-upload-pack 'in'\\''fra'",
		"git-upload-pack '--upload-pack=sh'",
		"git-receive-pack ''",
		"git-upload-pack 'Infra.git'",
	}
	for _, line := range bad {
		if cmd, isGit, err := Parse(line); !isGit || err == nil {
			t.Errorf("Parse(%q) = %+v, isGit=%v, err=%v; want git command with error", line, cmd, isGit, err)
		}
	}
	for _, line := range []string{"", "repos", "git-shell", "git-upload-packx 'a'", "sh -c id", "git status"} {
		if _, isGit, _ := Parse(line); isGit {
			t.Errorf("Parse(%q) treated as git", line)
		}
	}
}

func TestSplit(t *testing.T) {
	cases := map[string][]string{
		"":                             nil,
		"repos":                        {"repos"},
		"  user   add  alice ":         {"user", "add", "alice"},
		`key add 'ssh-ed25519 AAAA x'`: {"key", "add", "ssh-ed25519 AAAA x"},
		`key add "a \"b\" c"`:          {"key", "add", `a "b" c`},
		`grant '*' 'ggid/*' read`:      {"grant", "*", "ggid/*", "read"},
		`a\ b c`:                       {"a b", "c"},
		`''`:                           {""},
	}
	for in, want := range cases {
		got, err := Split(in)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("Split(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{`'open`, `"open`, `trailing\`} {
		if _, err := Split(bad); err == nil {
			t.Errorf("Split(%q) succeeded", bad)
		}
	}
}
