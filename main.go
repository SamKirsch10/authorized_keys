package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/samkirsch10/authorized_keys/internal"
	"golang.org/x/crypto/ssh"
)

// version is set at build time via -ldflags "-X main.version=..." (see .goreleaser.yml).
var version = "dev"

var (
	showVersion = flag.Bool("version", false, "Print the version and exit")

	server     = flag.Bool("server", false, "Set to server mode")
	port       = flag.Int("port", 80, "Port the server will listen on or the client will request")
	authFile   = flag.String("file", "", "Location of authorized_keys file to serve.")
	authServer = flag.String("auth-server", "", "Server endpoint for clients")
	signKey    = flag.String("sign-key", "", "Private SSH key the server signs authorized_keys with")
	verifyKey  = flag.String("verify-key", "", "Public SSH key the client requires authorized_keys to be signed by")

	client              = flag.Bool("client", false, "Set to client mode")
	user                = flag.String("user", "", "User to apply authorized_keys file in client mode.")
	clientCheckInterval = flag.Duration("inverval", 60*time.Second, "Interval to check server for updates")
)

func main() {
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	if *server && *client {
		log.Fatal("Only one of -server or -client toggles can be used!")
	} else if *server {
		if *authFile == "" {
			log.Fatal("-server mode requires -file to serve")
		}
	} else if *client && *user == "" {
		log.Fatal("-client requies a -user to managed its authorized_keys")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var process internal.ProcessRunner

	if *server {
		if *authFile == "" {
			log.Fatal("-file required when running in server mode.")
		}
		var signer ssh.Signer
		if *signKey != "" {
			var err error
			if signer, err = internal.LoadSigner(*signKey); err != nil {
				log.Fatalf("failed to load -sign-key: %v", err)
			}
		}
		process = internal.NewServer(*authFile, *port, signer)
	} else if *client {
		var pub ssh.PublicKey
		if *verifyKey != "" {
			var err error
			if pub, err = internal.LoadVerifyKey(*verifyKey); err != nil {
				log.Fatalf("failed to load -verify-key: %v", err)
			}
		}
		process = internal.NewClient(*user, *clientCheckInterval, fmt.Sprintf("%s:%d", *authServer, *port), pub)
	}

	if process == nil {
		log.Fatal("No process created. -client or -server required!")
	}

	process.Run(ctx)
}
