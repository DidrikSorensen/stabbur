// Package config reads and writes /etc/stabbur/stabbur.conf.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// Default locations.
const (
	DefaultPath        = "/etc/stabbur/stabbur.conf"
	DefaultDataDir     = "/var/lib/stabbur"
	DefaultCredentials = "/etc/stabbur/backup.env"
	DefaultBin         = "/usr/local/bin/stabbur"
)

// Config is the content of stabbur.conf.
type Config struct {
	// Host is the host name used in clone URLs.
	Host string `toml:"host"`
	// Port is the SSH port used in clone URLs.
	Port int `toml:"port"`
	// SSHUser is the system user git clients connect as.
	SSHUser string `toml:"ssh_user"`
	// DataDir holds users, rules and repositories.
	DataDir string `toml:"data_dir"`
	// AuthorizedKeys is the file stabbur manages. Default: ~SSHUser/.ssh/authorized_keys.
	AuthorizedKeys string `toml:"authorized_keys"`

	Backup Backup `toml:"backup"`
}

// Backup configures "stabbur backup". An empty Bucket disables it.
type Backup struct {
	Bucket string `toml:"bucket"`
	Region string `toml:"region"`
	// Prefix is prepended to object keys, e.g. "srv1" gives srv1/stabbur-<time>.tar.gz.
	Prefix string `toml:"prefix"`
	// Endpoint is empty for AWS, or the URL of another S3-compatible service.
	Endpoint string `toml:"endpoint"`
	// PathStyle uses https://endpoint/bucket/key URLs (most non-AWS services).
	PathStyle bool `toml:"path_style"`
	// Credentials is an env file with AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
	Credentials string `toml:"credentials"`
	// Stack is the CloudFormation stack that created the bucket, if any (informational).
	Stack string `toml:"stack"`
}

// Enabled reports whether backups are configured.
func (b Backup) Enabled() bool { return b.Bucket != "" }

var (
	hostRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
	userRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	prefixRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,200}$`)
)

// Default returns a configuration with all defaults filled in.
func Default() Config {
	return Config{Port: 22, SSHUser: "git", DataDir: DefaultDataDir}
}

// Load reads a configuration file. Unknown keys are an error, so typos are caught.
func Load(path string) (Config, error) {
	cfg := Default()
	md, err := toml.DecodeFile(path, &cfg)
	if err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return cfg, fmt.Errorf("%s: unknown settings: %s", path, strings.Join(keys, ", "))
	}
	if err := cfg.fill(); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) fill() error {
	if c.Backup.Enabled() && c.Backup.Credentials == "" {
		c.Backup.Credentials = DefaultCredentials
	}
	return c.Validate()
}

// Validate checks every value.
func (c Config) Validate() error {
	var errs []error
	if !hostRe.MatchString(c.Host) {
		errs = append(errs, fmt.Errorf("host %q is not a valid host name", c.Host))
	}
	if c.Port < 1 || c.Port > 65535 {
		errs = append(errs, fmt.Errorf("port %d is out of range", c.Port))
	}
	if !userRe.MatchString(c.SSHUser) {
		errs = append(errs, fmt.Errorf("ssh_user %q is not a valid user name", c.SSHUser))
	}
	if !filepath.IsAbs(c.DataDir) {
		errs = append(errs, fmt.Errorf("data_dir %q must be absolute", c.DataDir))
	}
	if c.AuthorizedKeys != "" && !filepath.IsAbs(c.AuthorizedKeys) {
		errs = append(errs, fmt.Errorf("authorized_keys %q must be absolute", c.AuthorizedKeys))
	}
	if b := c.Backup; b.Enabled() {
		if !bucketRe.MatchString(b.Bucket) {
			errs = append(errs, fmt.Errorf("backup.bucket %q is not a valid bucket name", b.Bucket))
		}
		if !regionRe.MatchString(b.Region) {
			errs = append(errs, fmt.Errorf("backup.region %q is not valid", b.Region))
		}
		if !prefixRe.MatchString(b.Prefix) || strings.Contains(b.Prefix, "..") {
			errs = append(errs, fmt.Errorf("backup.prefix %q is not valid", b.Prefix))
		}
		if b.Endpoint != "" && !strings.HasPrefix(b.Endpoint, "https://") && !strings.HasPrefix(b.Endpoint, "http://") {
			errs = append(errs, fmt.Errorf("backup.endpoint %q must be a URL", b.Endpoint))
		}
		if !filepath.IsAbs(b.Credentials) {
			errs = append(errs, fmt.Errorf("backup.credentials %q must be absolute", b.Credentials))
		}
	}
	return errors.Join(errs...)
}

// Render returns the file content for c, with comments.
func (c Config) Render() string {
	var b strings.Builder
	b.WriteString("# stabbur configuration. Written by \"stabbur setup\"; safe to edit by hand.\n\n")
	b.WriteString("# Host name and SSH port used in clone URLs.\n")
	fmt.Fprintf(&b, "host = %q\nport = %d\n\n", c.Host, c.Port)
	b.WriteString("# System user git clients connect as, and where stabbur keeps its data.\n")
	fmt.Fprintf(&b, "ssh_user = %q\ndata_dir = %q\n", c.SSHUser, c.DataDir)
	if c.AuthorizedKeys != "" {
		fmt.Fprintf(&b, "authorized_keys = %q\n", c.AuthorizedKeys)
	}
	if bk := c.Backup; bk.Enabled() {
		b.WriteString("\n# Nightly backup (stabbur backup) to S3.\n[backup]\n")
		fmt.Fprintf(&b, "bucket = %q\nregion = %q\nprefix = %q\n", bk.Bucket, bk.Region, bk.Prefix)
		if bk.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint = %q\npath_style = %t\n", bk.Endpoint, bk.PathStyle)
		}
		fmt.Fprintf(&b, "credentials = %q\n", bk.Credentials)
		if bk.Stack != "" {
			fmt.Fprintf(&b, "# Created by CloudFormation stack %q (delete the stack to remove the IAM user; the bucket is kept).\nstack = %q\n", bk.Stack, bk.Stack)
		}
	}
	return b.String()
}

// Credentials is an access key read from an env file.
type Credentials struct {
	KeyID, Secret, SessionToken string
}

// ReadCredentials reads AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (and optionally
// AWS_SESSION_TOKEN) from an env file.
func ReadCredentials(path string) (Credentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Credentials{}, err
	}
	var c Credentials
	for l := range strings.SplitSeq(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return c, fmt.Errorf("%s: bad line", path)
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "AWS_ACCESS_KEY_ID":
			c.KeyID = v
		case "AWS_SECRET_ACCESS_KEY":
			c.Secret = v
		case "AWS_SESSION_TOKEN":
			c.SessionToken = v
		}
	}
	if c.KeyID == "" || c.Secret == "" {
		return c, fmt.Errorf("%s: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are required", path)
	}
	return c, nil
}

// RenderCredentials returns env file content for c.
func RenderCredentials(c Credentials) string {
	s := "# S3 key used by stabbur backup. Written by \"stabbur setup\".\n" +
		"AWS_ACCESS_KEY_ID=" + c.KeyID + "\nAWS_SECRET_ACCESS_KEY=" + c.Secret + "\n"
	if c.SessionToken != "" {
		s += "AWS_SESSION_TOKEN=" + c.SessionToken + "\n"
	}
	return s
}
