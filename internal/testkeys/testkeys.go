// Package testkeys generates SSH public keys for tests.
package testkeys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
)

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

// Ed25519 returns a fresh ed25519 public key line with the given comment.
func Ed25519(comment string) string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	blob := append(sshString([]byte("ssh-ed25519")), sshString(pub)...)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		line += " " + comment
	}
	return line
}

// Blob builds a key line of type typ from raw SSH wire fields.
func Blob(typ string, fields ...[]byte) string {
	blob := sshString([]byte(typ))
	for _, f := range fields {
		blob = append(blob, sshString(f)...)
	}
	return typ + " " + base64.StdEncoding.EncodeToString(blob)
}
