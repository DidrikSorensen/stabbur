package sshkey

import (
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DidrikSorensen/stabbur/internal/testkeys"
)

func TestParseEd25519(t *testing.T) {
	line := testkeys.Ed25519("alice@laptop")
	k, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if k.Type != "ssh-ed25519" || k.Comment != "alice@laptop" || k.String() != line {
		t.Fatalf("unexpected key %+v", k)
	}
	if !strings.HasPrefix(k.Fingerprint(), "SHA256:") {
		t.Fatal(k.Fingerprint())
	}
}

func TestFingerprintMatchesSSHKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	line := testkeys.Ed25519("x")
	p := filepath.Join(t.TempDir(), "k.pub")
	if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(keygen, "-lf", p).Output()
	if err != nil {
		t.Fatal(err)
	}
	k, _ := Parse(line)
	if !strings.Contains(string(out), k.Fingerprint()) {
		t.Fatalf("ssh-keygen says %q, we say %s", out, k.Fingerprint())
	}
}

func TestParseRejects(t *testing.T) {
	good := testkeys.Ed25519("")
	smallRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"empty":            "",
		"one field":        "ssh-ed25519",
		"options":          `command="sh" ` + good,
		"restrict option":  "restrict " + good,
		"dss":              strings.Replace(good, "ssh-ed25519", "ssh-dss", 1),
		"type mismatch":    strings.Replace(good, "ssh-ed25519", "ecdsa-sha2-nistp256", 1),
		"bad base64":       "ssh-ed25519 !!!notbase64",
		"truncated":        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA",
		"short ed25519":    testkeys.Blob("ssh-ed25519", make([]byte, 16)),
		"small rsa":        testkeys.Blob("ssh-rsa", big.NewInt(65537).Bytes(), smallRSA.N.Bytes()),
		"length overflow":  "ssh-ed25519 /////w==",
		"private key text": "-----BEGIN OPENSSH PRIVATE KEY-----",
	}
	for name, line := range cases {
		if _, err := Parse(line); err == nil {
			t.Errorf("%s: Parse(%q) succeeded, want error", name, line)
		}
	}
}

func TestParseRSA(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(testkeys.Blob("ssh-rsa", big.NewInt(65537).Bytes(), k.N.Bytes())); err != nil {
		t.Fatal(err)
	}
}

func TestCommentSanitised(t *testing.T) {
	line := testkeys.Ed25519("") + ` evil" ,command="sh"` + "\x1b[31m"
	k, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(k.Comment, "\" ,=\x1b[") {
		t.Fatalf("comment not sanitised: %q", k.Comment)
	}
	long, _ := Parse(testkeys.Ed25519(strings.Repeat("a", 500)))
	if len(long.Comment) > maxCommentLen {
		t.Fatalf("comment too long: %d", len(long.Comment))
	}
}

func TestParseAll(t *testing.T) {
	text := "# comment\n\n" + testkeys.Ed25519("a") + "\n" + testkeys.Ed25519("b") + "\n"
	keys, err := ParseAll(text)
	if err != nil || len(keys) != 2 {
		t.Fatalf("got %d keys, %v", len(keys), err)
	}
	if _, err := ParseAll(testkeys.Ed25519("a") + "\ngarbage line\n"); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("want line 2 error, got %v", err)
	}
}
