package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "stabbur.conf")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(write(t, `host = "git.example.com"`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 22 || cfg.SSHUser != "git" || cfg.DataDir != DefaultDataDir || cfg.Backup.Enabled() {
		t.Fatalf("defaults: %+v", cfg)
	}
}

func TestRenderRoundTrip(t *testing.T) {
	cfg := Config{Host: "git.example.com", Port: 2222, SSHUser: "git", DataDir: "/var/lib/stabbur",
		AuthorizedKeys: "/var/lib/stabbur/.ssh/authorized_keys",
		Backup: Backup{Bucket: "stabbur-x-1", Region: "eu-north-1", Prefix: "srv1", Endpoint: "https://s3.example.com",
			PathStyle: true, Credentials: "/etc/stabbur/backup.env", Stack: "stabbur-backup-x"}}
	got, err := Load(write(t, cfg.Render()))
	if err != nil {
		t.Fatal(err)
	}
	if got != cfg {
		t.Fatalf("round trip:\n%+v\n%+v", got, cfg)
	}
}

func TestBackupCredentialsDefault(t *testing.T) {
	cfg, err := Load(write(t, "host = \"h\"\n[backup]\nbucket = \"my-bucket\"\nregion = \"eu-north-1\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Backup.Credentials != DefaultCredentials {
		t.Fatalf("credentials = %q", cfg.Backup.Credentials)
	}
}

func TestLoadRejects(t *testing.T) {
	cases := map[string]string{
		"unknown key":    "host = \"h\"\nhots = \"typo\"\n",
		"bad host":       `host = "a b"`,
		"no host":        `port = 22`,
		"bad port":       "host = \"h\"\nport = 70000\n",
		"relative data":  "host = \"h\"\ndata_dir = \"data\"\n",
		"bad user":       "host = \"h\"\nssh_user = \"Git User\"\n",
		"bad bucket":     "host = \"h\"\n[backup]\nbucket = \"Bad_Bucket\"\nregion = \"eu-north-1\"\n",
		"bad prefix":     "host = \"h\"\n[backup]\nbucket = \"good\"\nregion = \"eu-north-1\"\nprefix = \"../x\"\n",
		"bad endpoint":   "host = \"h\"\n[backup]\nbucket = \"good\"\nregion = \"eu-north-1\"\nendpoint = \"s3.example.com\"\n",
		"not toml":       "host = ",
		"unknown backup": "host = \"h\"\n[backup]\nbucket = \"good\"\nregion = \"r\"\nsecret = \"x\"\n",
	}
	for name, content := range cases {
		if _, err := Load(write(t, content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCredentials(t *testing.T) {
	c := Credentials{KeyID: "AKIAEXAMPLE", Secret: "s3cr3t/+="}
	p := write(t, RenderCredentials(c))
	got, err := ReadCredentials(p)
	if err != nil || got != c {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ReadCredentials(write(t, "AWS_ACCESS_KEY_ID=x\n")); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("missing secret: %v", err)
	}
}
