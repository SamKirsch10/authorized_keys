package main

import (
	"context"
	"flag"
	"log"
	"time"

	"github.com/samkirsch10/authorized_keys/internal"
)

var (
	server   = flag.Bool("server", false, "Set to server mode")
	port     = flag.String("port", "8111", "Port the server will listen on or the client will request")
	authFile = flag.String("file", "", "Location of authorized_keys file to serve.")

	client              = flag.Bool("client", false, "Set to client mode")
	user                = flag.String("user", "sam", "User to apply authorized_keys file in client mode.")
	clientCheckInterval = 60 * time.Second

	authServer = "192.168.1.3:" + *port
)

func main() {
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *server && *client {
		log.Fatal("Only one of -server or -client toggles can be used!")
	}

	var process internal.ProcessRunner

	if *server {
		if *authFile == "" {
			log.Fatal("-file required when running in server mode.")
		}
		process = internal.NewServer(*authFile, *port)
	} else if *client {
		process = internal.NewClient(*user, clientCheckInterval, authServer)
	}

	if process == nil {
		log.Fatal("No process created. -client or -server required!")
	}

	process.Run(ctx)
}
