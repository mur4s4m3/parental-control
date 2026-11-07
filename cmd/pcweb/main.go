// Command pcweb serves the unprivileged admin UI. It never touches the database
// or logind directly; all operations are forwarded to pcd over a Unix socket.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/mur4s4m3/parental-control/internal/config"
	"github.com/mur4s4m3/parental-control/internal/webui"
)

var version = "dev"

func main() {
	var (
		configPath  string
		showVersion bool
	)
	flag.StringVar(&configPath, "config", "/etc/parental-control/web.toml", "path to web config")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Println(version)
		return
	}

	cfg, err := config.LoadWeb(configPath)
	if err != nil {
		slog.Error("load web config", "err", err)
		os.Exit(1)
	}
	srv, err := webui.New(cfg)
	if err != nil {
		slog.Error("create web server", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	slog.Info("admin UI listening", "version", version, "listen", cfg.Listen, "tls", cfg.TLSCert != "")
	if err := srv.Run(ctx); err != nil {
		slog.Error("admin UI stopped", "err", err)
		os.Exit(1)
	}
}
