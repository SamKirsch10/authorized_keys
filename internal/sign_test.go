package internal

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newTestSigner(t *testing.T, key crypto.Signer) ssh.Signer {
	t.Helper()
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestSignVerify(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other := newTestSigner(t, otherKey)

	contents := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0 alice@laptop\n")

	for name, signer := range map[string]ssh.Signer{
		"ed25519": newTestSigner(t, edKey),
		"rsa":     newTestSigner(t, rsaKey),
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := signContents(signer, contents)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyContents(signer.PublicKey(), contents, sig); err != nil {
				t.Errorf("valid signature rejected: %v", err)
			}
			if err := verifyContents(signer.PublicKey(), append(contents, "ssh-ed25519 AAAA evil\n"...), sig); err == nil {
				t.Error("tampered contents accepted")
			}
			if err := verifyContents(other.PublicKey(), contents, sig); err == nil {
				t.Error("signature from a different key accepted")
			}
			if err := verifyContents(signer.PublicKey(), contents, ""); err == nil {
				t.Error("unsigned response accepted")
			}
			if err := verifyContents(signer.PublicKey(), contents, "not base64!"); err == nil {
				t.Error("garbage signature accepted")
			}
		})
	}
}
