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
	listenAddr := flag.String("listen", "", "Listen address (e.g. unix:///run/faultline/agent.sock or tcp://0.0.0.0:7434); overrides --socket")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	addr := *listenAddr
	if addr == "" {
		addr = *socketPath
	}

	srv := agent.NewServer(addr, version)
	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("faultline-agent failed: %v", err)
	}
}
