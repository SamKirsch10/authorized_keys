package internal

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"time"
)

type Client struct {
	user       string
	interval   time.Duration
	authServer string
}

func NewClient(user string, interval time.Duration, authServer string) ProcessRunner {
	return &Client{
		user:       user,
		interval:   interval,
		authServer: authServer,
	}
}

func (c *Client) resolveTarget() (targetPath string, uid int, gid int, hasOwner bool) {
	if u, err := osuser.Lookup(c.user); err == nil {
		parsedUID, uidErr := strconv.Atoi(u.Uid)
		parsedGID, gidErr := strconv.Atoi(u.Gid)
		if uidErr == nil && gidErr == nil {
			uid, gid, hasOwner = parsedUID, parsedGID, true
		} else {
			log.Printf("warning: failed to parse uid/gid (%q/%q) for user %q\n", u.Uid, u.Gid, c.user)
		}
		targetPath = filepath.Join(u.HomeDir, ".ssh", "authorized_keys_managed")
	} else {
		log.Printf("warning: failed to look up user %q: %v; skipping chown\n", c.user, err)
		targetPath = fmt.Sprintf("/home/%s/.ssh/authorized_keys_managed", c.user)
		if c.user == "root" {
			targetPath = "/root/.ssh/authorized_keys_managed"
		}
	}

	return targetPath, uid, gid, hasOwner
}

func (c *Client) Run(ctx context.Context) {
	targetFile, uid, gid, hasOwner := c.resolveTarget()
	ticker := time.NewTicker(c.interval)
	cl := http.DefaultClient
	log.Printf("will check for new file every %s and write to %s", c.interval.String(), targetFile)
	c.getFile(cl, targetFile, uid, gid, hasOwner)

	for {
		select {
		case <-ticker.C:
			c.getFile(cl, targetFile, uid, gid, hasOwner)
		case <-ctx.Done():
			return
		}
	}
}

func (c *Client) getFile(cl *http.Client, targetFile string, uid, gid int, hasOwner bool) {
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

	if existing, err := os.ReadFile(targetFile); err == nil && bytes.Equal(existing, f) {
		return
	}

	if err = os.WriteFile(targetFile, f, 0600); err != nil {
		log.Printf("failed to write new authorized keys file to %s: %v", targetFile, err)
		return
	}
	if err = os.Chmod(targetFile, 0600); err != nil {
		log.Printf("warning: failed to chmod %s to 0600: %v", targetFile, err)
	}
	if hasOwner {
		if err = os.Chown(targetFile, uid, gid); err != nil {
			log.Printf("warning: failed to chown %s to %d:%d: %v", targetFile, uid, gid, err)
		}
	}
	log.Printf("successfully wrote %s with %d keys\n", targetFile, len(keys))
}
