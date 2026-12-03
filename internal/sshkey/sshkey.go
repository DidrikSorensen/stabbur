// Package sshkey parses and validates OpenSSH public keys without depending on
// golang.org/x/crypto. Only the fields stabbur needs are decoded.
package sshkey

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	maxBlobLen    = 16 * 1024
	maxCommentLen = 64
	minRSABits    = 2048
)

var allowedTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"sk-ssh-ed25519@openssh.com":         true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-rsa":                            true,
}

// Key is a parsed public key.
type Key struct {
	Type    string
	Blob    []byte
	Comment string
}

// Parse parses one public key in authorized_keys format ("type base64 [comment]").
// Lines with options in front of the key are rejected on purpose: stabbur adds
// its own options and never lets a user supply them.
func Parse(line string) (Key, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return Key{}, errors.New("not an SSH public key (expected \"<type> <base64> [comment]\")")
	}
	typ := fields[0]
	if !allowedTypes[typ] {
		return Key{}, fmt.Errorf("unsupported key type %q (options in front of the key are not allowed)", typ)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return Key{}, errors.New("key data is not valid base64")
	}
	if len(blob) > maxBlobLen {
		return Key{}, errors.New("key data too large")
	}
	if err := checkBlob(typ, blob); err != nil {
		return Key{}, err
	}
	return Key{Type: typ, Blob: blob, Comment: sanitizeComment(strings.Join(fields[2:], " "))}, nil
}

// ParseAll parses every non-empty, non-comment line in text.
func ParseAll(text string) ([]Key, error) {
	var keys []Key
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := Parse(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		keys = append(keys, k)
	}
	return keys, sc.Err()
}

// String returns the key in authorized_keys format.
func (k Key) String() string {
	s := k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob)
	if k.Comment != "" {
		s += " " + k.Comment
	}
	return s
}

// Fingerprint returns the OpenSSH SHA256 fingerprint ("SHA256:...").
func (k Key) Fingerprint() string {
	sum := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Equal reports whether two keys are the same key (comments are ignored).
func (k Key) Equal(o Key) bool {
	return k.Type == o.Type && string(k.Blob) == string(o.Blob)
}

func checkBlob(typ string, blob []byte) error {
	r := reader{b: blob}
	inner, ok := r.str()
	if !ok || string(inner) != typ {
		return errors.New("key data does not match key type")
	}
	switch typ {
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		pub, ok := r.str()
		if !ok || len(pub) != 32 {
			return errors.New("malformed ed25519 key")
		}
	case "ssh-rsa":
		if _, ok := r.str(); !ok { // e
			return errors.New("malformed RSA key")
		}
		n, ok := r.str()
		if !ok {
			return errors.New("malformed RSA key")
		}
		if bits := new(big.Int).SetBytes(n).BitLen(); bits < minRSABits {
			return fmt.Errorf("RSA key too small (%d bits, need %d)", bits, minRSABits)
		}
	default: // ecdsa variants: curve name + point
		if _, ok := r.str(); !ok {
			return errors.New("malformed ECDSA key")
		}
		if _, ok := r.str(); !ok {
			return errors.New("malformed ECDSA key")
		}
	}
	return nil
}

type reader struct {
	b []byte
}

func (r *reader) str() ([]byte, bool) {
	if len(r.b) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(len(r.b)-4) {
		return nil, false
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s, true
}

// sanitizeComment keeps comments harmless inside authorized_keys and terminals.
func sanitizeComment(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.ContainsRune("@._+-", c):
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= maxCommentLen {
			break
		}
	}
	return strings.Trim(b.String(), "_")
}
