package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/faultline-dev/faultline/internal/agent"
)

var version = "0.1.0-dev"

func main() {
	socketPath := flag.String("socket", "/run/faultline/agent.sock", "Unix domain socket path to listen on")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := agent.NewServer(*socketPath, version)
	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("faultline-agent failed: %v", err)
	}
}
