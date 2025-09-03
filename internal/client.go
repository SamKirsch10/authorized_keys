package internal

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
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

func (c *Client) Run(ctx context.Context) {
	targetFile := fmt.Sprintf("/home/%s/.ssh/authorized_keys", c.user)
	ticker := time.NewTicker(c.interval)
	cl := http.DefaultClient
	log.Printf("will check for new file every %s", c.interval.String())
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
	} else {
		f, err := io.ReadAll(resp.Body)
		if err != nil {
			log.Printf("got error from reading new authorized_keys! %v\n", err)
		} else {
			if err = os.WriteFile(targetFile, f, 0600); err != nil {
				log.Printf("failed to write new authorized keys file to %s: %v", targetFile, err)
			} else {
				os.Chown(targetFile, 1000, 1000)
				log.Println("successfully wrote new file")
			}
		}
	}
}
