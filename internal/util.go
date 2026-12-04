package internal

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"
)

type ProcessRunner interface {
	Run(ctx context.Context)
}

// checkBasicAuthAndSSH verifies basic auth and tests SSH login to authServer
func checkBasicAuthAndSSH(r *http.Request) (string, bool) {
	username, password, ok := r.BasicAuth()
	if !ok {
		return "", false
	}
	config := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	client, err := ssh.Dial("tcp", "localhost:22", config)
	if err != nil {
		return fmt.Sprintf("Failed to connect to SSH server: %q", err), false
	}
	client.Close()
	return username, true
}
