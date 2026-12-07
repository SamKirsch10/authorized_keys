package internal

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

type Client struct {
	user       string
	interval   time.Duration
	authServer string
	verifyKey  ssh.PublicKey // nil when accepting unsigned files
}

func NewClient(user string, interval time.Duration, authServer string, verifyKey ssh.PublicKey) ProcessRunner {
	return &Client{
		user:       user,
		interval:   interval,
		authServer: authServer,
		verifyKey:  verifyKey,
	}
}

func (c *Client) Run(ctx context.Context) {
	targetFile := fmt.Sprintf("/home/%s/.ssh/authorized_keys", c.user)
	ticker := time.NewTicker(c.interval)
	cl := http.DefaultClient
	log.Printf("will check for new file every %s", c.interval.String())
	if c.verifyKey == nil {
		log.Println("no -verify-key given, accepting unsigned authorized_keys")
	} else {
		log.Printf("requiring files signed by %s\n", ssh.FingerprintSHA256(c.verifyKey))
	}
	c.getFile(cl, targetFile)

	for {
		select {
		case <-ticker.C:
			c.getFile(cl, targetFile)
		case <-ctx.Done():
			return
		}
	}
}

func (c *Client) getFile(cl *http.Client, targetFile string) {
	resp, err := cl.Get(fmt.Sprintf("http://%s", c.authServer))
	if err != nil {
		log.Printf("got error from requesting new authorized_keys! %v\n", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("server returned %s, keeping existing authorized_keys\n", resp.Status)
		return
	}

	f, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("got error from reading new authorized_keys! %v\n", err)
		return
	}

	if c.verifyKey != nil {
		if err := verifyContents(c.verifyKey, f, resp.Header.Get(signatureHeader)); err != nil {
			log.Printf("signature check failed, keeping existing authorized_keys: %v\n", err)
			return
		}
	}

	// Never write a file that would lock everyone out or that sshd would choke on.
	keys, errs := parseAuthorizedKeys(string(f))
	if len(errs) > 0 {
		for _, e := range errs {
			log.Printf("invalid key on line %d: %s\n", e.Line, e.Reason)
		}
		log.Println("keeping existing authorized_keys")
		return
	}
	if len(keys) == 0 {
		log.Println("server returned no keys, keeping existing authorized_keys")
		return
	}

	if err = os.WriteFile(targetFile, f, 0600); err != nil {
		log.Printf("failed to write new authorized keys file to %s: %v", targetFile, err)
	} else {
		os.Chown(targetFile, 1000, 1000)
		log.Printf("successfully wrote new file with %d keys\n", len(keys))
	}
}
