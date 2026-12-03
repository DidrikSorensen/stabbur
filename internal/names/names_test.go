package names

import "testing"

func TestValidUser(t *testing.T) {
	for _, ok := range []string{"a", "didrik", "alice-b", "bob_2", "a234567890123456789012345678901b"} {
		if err := ValidUser(ok); err != nil {
			t.Errorf("ValidUser(%q) = %v, want ok", ok, err)
		}
	}
	for _, bad := range []string{"", "1abc", "Alice", "al ice", "a\"b", "a;b", "-a", "a/b", "æøå",
		"a2345678901234567890123456789012b", "a\nb", "*"} {
		if ValidUser(bad) == nil {
			t.Errorf("ValidUser(%q) = ok, want error", bad)
		}
	}
}

func TestNormalizeRepo(t *testing.T) {
	cases := map[string]string{
		"infra":        "infra",
		"infra.git":    "infra",
		"/infra.git":   "infra",
		"ggid/api.git": "ggid/api",
		"/ggid/api":    "ggid/api",
		"a/b/c/d":      "a/b/c/d",
		"my.repo":      "my.repo",
		"hive-3d":      "hive-3d",
		"x_y":          "x_y",
	}
	for in, want := range cases {
		got, err := NormalizeRepo(in)
		if err != nil || got != want {
			t.Errorf("NormalizeRepo(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", ".git", "/", "../etc", "a/../b", "a//b", "a/", "//a", ".hidden",
		"a/.git/b", "foo.git/bar", "a..b", "A", "a b", "a/b/c/d/e", "~/a", "a\x00b", "-rf", "a/-b",
		"a\\b", "a:b"} {
		if got, err := NormalizeRepo(bad); err == nil {
			t.Errorf("NormalizeRepo(%q) = %q, want error", bad, got)
		}
	}
}

func TestPattern(t *testing.T) {
	for _, ok := range []string{"*", "infra", "ggid/*", "ggid/api", "a/b/*"} {
		if err := ValidPattern(ok); err != nil {
			t.Errorf("ValidPattern(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "**", "ggid*", "*/x", "ggid/**", "infra.git", "/infra", "ggid.git/*", "../*", "a/*/b"} {
		if ValidPattern(bad) == nil {
			t.Errorf("ValidPattern(%q) = ok, want error", bad)
		}
	}
	match := []struct {
		p, r string
		want bool
	}{
		{"*", "anything/deep", true},
		{"infra", "infra", true},
		{"infra", "infra2", false},
		{"ggid/*", "ggid/api", true},
		{"ggid/*", "ggid/plugins/x", true},
		{"ggid/*", "ggid", false},
		{"ggid/*", "ggidx/api", false},
	}
	for _, c := range match {
		if got := Match(c.p, c.r); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.p, c.r, got, c.want)
		}
	}
}
