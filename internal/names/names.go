// Package names validates user names, repository names and repository patterns.
//
// These checks are the first line of defence: user names end up inside the
// forced command in authorized_keys, and repository names end up as paths on
// disk. Everything is deliberately strict (lowercase ASCII only).
package names

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	maxRepoDepth = 4
	maxRepoLen   = 200
)

var (
	userRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	segmentRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// ValidUser reports whether s is an acceptable user name.
func ValidUser(s string) error {
	if !userRe.MatchString(s) {
		return fmt.Errorf("invalid user name %q: use 1-32 of a-z, 0-9, '_' and '-', starting with a letter", s)
	}
	return nil
}

// NormalizeRepo turns what a client sends ("infra", "infra.git", "/ggid/api.git")
// into the canonical repository name ("infra", "ggid/api"), or returns an error.
func NormalizeRepo(s string) (string, error) {
	name := strings.TrimPrefix(s, "/")
	name = strings.TrimSuffix(name, ".git")
	if name == "" {
		return "", errors.New("empty repository name")
	}
	if len(name) > maxRepoLen {
		return "", fmt.Errorf("repository name too long (max %d)", maxRepoLen)
	}
	segs := strings.Split(name, "/")
	if len(segs) > maxRepoDepth {
		return "", fmt.Errorf("repository name %q is nested too deep (max %d levels)", name, maxRepoDepth)
	}
	for _, seg := range segs {
		if !segmentRe.MatchString(seg) || strings.Contains(seg, "..") || strings.HasSuffix(seg, ".git") {
			return "", fmt.Errorf("invalid repository name %q: use a-z, 0-9, '.', '_' and '-' separated by '/'", s)
		}
	}
	return name, nil
}

// ValidPattern reports whether p is a valid repository pattern:
// "*" (every repository), "prefix/*" (everything below prefix) or an exact name.
func ValidPattern(p string) error {
	if p == "*" {
		return nil
	}
	if prefix, ok := strings.CutSuffix(p, "/*"); ok {
		if n, err := NormalizeRepo(prefix); err != nil || n != prefix {
			return fmt.Errorf("invalid pattern %q", p)
		}
		return nil
	}
	n, err := NormalizeRepo(p)
	if err != nil || n != p {
		return fmt.Errorf("invalid pattern %q: use an exact name without .git, \"group/*\" or \"*\"", p)
	}
	return nil
}

// Match reports whether the canonical repository name repo matches pattern.
func Match(pattern, repo string) bool {
	if pattern == "*" {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "/*"); ok {
		return strings.HasPrefix(repo, prefix+"/")
	}
	return pattern == repo
}
