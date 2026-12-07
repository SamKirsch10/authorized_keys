package internal

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

// signatureHeader carries the signature alongside the file in the same response,
// so clients never pair a file with the signature of a different version.
const signatureHeader = "X-Authorized-Keys-Signature"

// signatureNamespace is prefixed to the contents before signing so a signature
// made by this tool can't be replayed as a signature over something else.
const signatureNamespace = "authorized_keys-v1\n"

// LoadSigner reads an unencrypted SSH private key used to sign served files.
func LoadSigner(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("parsing private key %s: %w", path, err)
	}
	return signer, nil
}

// LoadVerifyKey reads an SSH public key (authorized_keys format) used by clients
// to verify served files.
func LoadVerifyKey(path string) (ssh.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, fmt.Errorf("parsing public key %s: %w", path, err)
	}
	return pub, nil
}

func signContents(signer ssh.Signer, contents []byte) (string, error) {
	data := append([]byte(signatureNamespace), contents...)
	var sig *ssh.Signature
	var err error
	// Plain Sign on an RSA key uses SHA-1; ask for SHA-256 instead.
	if as, ok := signer.(ssh.AlgorithmSigner); ok && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		sig, err = as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA256)
	} else {
		sig, err = signer.Sign(rand.Reader, data)
	}
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), nil
}

func verifyContents(pub ssh.PublicKey, contents []byte, encodedSig string) error {
	if encodedSig == "" {
		return errors.New("response is not signed")
	}
	raw, err := base64.StdEncoding.DecodeString(encodedSig)
	if err != nil {
		return fmt.Errorf("decoding signature: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil {
		return fmt.Errorf("parsing signature: %w", err)
	}
	return pub.Verify(append([]byte(signatureNamespace), contents...), &sig)
}
