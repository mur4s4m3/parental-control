// Command pcd is the root daemon. It answers PAM account checks, records logind
// session usage and enforces expired budgets.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/crypto/bcrypt"

	"github.com/mur4s4m3/parental-control/internal/config"
	"github.com/mur4s4m3/parental-control/internal/ipc"
	"github.com/mur4s4m3/parental-control/internal/logind"
	"github.com/mur4s4m3/parental-control/internal/service"
	"github.com/mur4s4m3/parental-control/internal/store"
)

var version = "dev"

func main() {
	var (
		configPath   string
		hashPassword bool
	)
	flag.StringVar(&configPath, "config", "/etc/parental-control/config.toml", "path to daemon config")
	flag.BoolVar(&hashPassword, "hash-password", false, "read a password from stdin and print its bcrypt hash")
	flag.Parse()

	if hashPassword {
		if err := printHash(os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, "hash-password:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(configPath); err != nil {
		slog.Error("daemon stopped", "err", err)
		os.Exit(1)
	}
}

func printHash(r io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return err
	}
	password := strings.TrimRight(string(raw), "\r\n")
	if password == "" {
		return errors.New("empty password")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	fmt.Println(string(hash))
	return nil
}

func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Daemon.Database)
	if err != nil {
		return err
	}
	defer st.Close()

	lm, err := logind.New(cfg.Logind.Enabled)
	if err != nil {
		return err
	}
	svc := service.New(cfg, st, lm, version)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pamServer, err := ipc.NewPAMServer(cfg.Daemon.PAMSocket, svc)
	if err != nil {
		return err
	}
	adminServer, err := ipc.NewAdminServer(cfg.Daemon.AdminSocket, cfg.Daemon.WebUser, svc)
	if err != nil {
		pamServer.Close()
		return err
	}
	defer adminServer.Close()
	defer pamServer.Close()

	errCh := make(chan error, 3)
	go func() { errCh <- pamServer.Serve(ctx) }()
	go func() { errCh <- adminServer.Serve(ctx) }()
	go func() { errCh <- svc.Run(ctx) }()

	slog.Info("parental-control daemon started",
		"version", version,
		"pam_socket", cfg.Daemon.PAMSocket,
		"admin_socket", cfg.Daemon.AdminSocket,
		"database", cfg.Daemon.Database,
		"logind", cfg.Logind.Enabled,
	)

	select {
	case <-ctx.Done():
		slog.Info("shutting down")
	case err := <-errCh:
		if err != nil {
			stop()
			return err
		}
	}
	pamServer.Close()
	adminServer.Close()
	return nil
}
