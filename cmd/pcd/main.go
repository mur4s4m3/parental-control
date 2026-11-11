// Command pcd is the root daemon. It answers PAM account checks, records logind
// session usage and enforces expired budgets.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"

	"github.com/mur4s4m3/parental-control/internal/config"
	"github.com/mur4s4m3/parental-control/internal/ipc"
	"github.com/mur4s4m3/parental-control/internal/logind"
	"github.com/mur4s4m3/parental-control/internal/pamhook"
	"github.com/mur4s4m3/parental-control/internal/service"
	"github.com/mur4s4m3/parental-control/internal/store"
)

var version = "dev"

// bcrypt only looks at the first 72 bytes of a password and errors on longer
// input; reject it explicitly instead of returning a cryptic message.
const maxPasswordBytes = 72

func main() {
	var (
		configPath   string
		hashPassword bool
		checkPAM     bool
		checkAccount string
	)
	flag.StringVar(&configPath, "config", "/etc/parental-control/config.toml", "path to daemon config")
	flag.BoolVar(&hashPassword, "hash-password", false, "read a password from stdin and print its bcrypt hash")
	flag.BoolVar(&checkPAM, "check-pam", false, "print whether PAM logins actually reach the parental-control module, then exit")
	flag.StringVar(&checkAccount, "check-account", "", "print the stored rules and the PAM decision for USERNAME, then exit")
	flag.Parse()

	if hashPassword {
		if err := hashPasswordCommand(os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "hash-password:", err)
			os.Exit(1)
		}
		return
	}
	if checkPAM {
		fmt.Print(pamStatusText())
		return
	}
	if checkAccount != "" {
		if err := checkAccountCommand(configPath, checkAccount, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "check-account:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(configPath); err != nil {
		slog.Error("daemon stopped", "err", err)
		os.Exit(1)
	}
}

// pamStatusText renders the PAM wiring report for `pcd -check-pam`.
func pamStatusText() string {
	report := pamhook.Scan(pamhook.DefaultDir)
	var b strings.Builder
	if report.Err != nil {
		fmt.Fprintf(&b, "PAM configuration: %v\n", report.Err)
		return b.String()
	}
	fmt.Fprintf(&b, "PAM configuration directory: %s\n", report.Dir)
	if report.Active() {
		fmt.Fprintf(&b, "login checks:                ACTIVE (reached from %s)\n",
			strings.Join(report.Services, ", "))
	} else {
		b.WriteString("login checks:                NOT ACTIVE\n")
		b.WriteString("  No PAM service includes the parental-control module, so an account\n")
		b.WriteString("  outside its allowed hours is allowed to log in and only its session is\n")
		b.WriteString("  terminated after grace_seconds.\n")
		b.WriteString("  Fix: sudo ./install.sh --enable-pam   (or add\n")
		b.WriteString("       '@include parental-control' to /etc/pam.d/common-account)\n")
	}
	if report.CommonAccountStale {
		b.WriteString("warning:                     /etc/pam.d/common-account exists but does not\n")
		b.WriteString("  include the parental-control hook. Almost every login includes that file,\n")
		b.WriteString("  so password logins through the display manager are not checked. This is\n")
		b.WriteString("  what happens when pam-auth-update (or a package upgrade) regenerates it.\n")
		b.WriteString("  Fix: sudo ./install.sh --enable-pam\n")
	}
	if len(report.Autologin) > 0 {
		fmt.Fprintf(&b, "autologin:                   %s (no login check)\n",
			strings.Join(report.Autologin, ", "))
		b.WriteString("  Sessions started by these services skip the account phase entirely.\n")
		b.WriteString("  Either disable automatic login or rerun install.sh --enable-pam,\n")
		b.WriteString("  which also wires the autologin services it finds.\n")
	} else {
		b.WriteString("autologin:                   none detected\n")
	}
	return b.String()
}

// pamWiringLine summarises the PAM wiring in one line.
func pamWiringLine() string {
	report := pamhook.Scan(pamhook.DefaultDir)
	if report.Err != nil {
		return fmt.Sprintf("PAM wiring:  unknown (%v)", report.Err)
	}
	if !report.Active() {
		return "PAM wiring:  NOT ACTIVE - logins are never refused; run install.sh --enable-pam"
	}
	line := "PAM wiring:  ACTIVE"
	if len(report.Autologin) > 0 {
		line += fmt.Sprintf(" (but %s bypass it)", strings.Join(report.Autologin, ", "))
	}
	return line
}

// checkAccountCommand prints what pcd would answer for username. It answers the
// two remaining questions when a login is still allowed although the hook is
// installed: is the account managed, and does the schedule deny right now?
func checkAccountCommand(configPath, username string, out io.Writer) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Daemon.Database)
	if err != nil {
		return err
	}
	defer st.Close()
	lm, err := logind.New(false)
	if err != nil {
		return err
	}
	svc := service.New(cfg, st, lm, version)
	explain, err := svc.ExplainAccount(context.Background(), username)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, pamWiringLine())
	fmt.Fprintln(out)
	_, err = io.WriteString(out, explain.Text())
	return err
}

// logPAMStatus records at startup whether logins are actually checked. Without
// it the only symptom of a missing include is a session that closes shortly
// after a successful login, which is confusing.
func logPAMStatus() {
	report := pamhook.Scan(pamhook.DefaultDir)
	if report.Err != nil {
		slog.Debug("pam configuration scan failed", "err", report.Err)
		return
	}
	if report.Active() {
		slog.Info("pam login check active", "services", strings.Join(report.Services, ","))
	} else {
		slog.Warn("pam login check is not wired into any PAM service; off-hours logins are allowed and the session is terminated after the grace period",
			"pam_dir", report.Dir,
			"fix", "sudo install.sh --enable-pam (or add '@include parental-control' to /etc/pam.d/common-account)")
	}
	if len(report.Autologin) > 0 {
		slog.Warn("autologin PAM services bypass the login check; managed accounts using them can log in at any time",
			"services", strings.Join(report.Autologin, ","),
			"fix", "disable automatic login or rerun install.sh --enable-pam")
	}
	if report.CommonAccountStale {
		slog.Warn("common-account does not include the parental-control hook; password logins through the display manager are not refused",
			"file", filepath.Join(report.Dir, "common-account"),
			"fix", "sudo install.sh --enable-pam")
	}
}

// hashPasswordCommand reads the password from a pipe or prompts on a terminal.
// Without the terminal branch, an interactive `pcd -hash-password` blocks until
// stdin is closed and appears to do nothing.
func hashPasswordCommand(in io.Reader, out, errOut io.Writer) error {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		password, err := promptPassword(f, errOut)
		if err != nil {
			return err
		}
		return writeHash(password, out)
	}
	return hashFromReader(in, out)
}

func promptPassword(f *os.File, errOut io.Writer) (string, error) {
	prompt := func(label string) ([]byte, error) {
		fmt.Fprint(errOut, label)
		raw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(errOut)
		return raw, err
	}

	first, err := prompt("Password: ")
	if err != nil {
		return "", fmt.Errorf("read password (or pipe it: printf '%%s\\n' 'secret' | pcd -hash-password): %w", err)
	}
	second, err := prompt("Repeat password: ")
	if err != nil {
		return "", err
	}
	if !bytes.Equal(first, second) {
		return "", errors.New("passwords do not match")
	}
	return string(first), nil
}

func hashFromReader(r io.Reader, w io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return err
	}
	if len(raw) >= 4096 {
		return errors.New("password input is too long")
	}
	password := strings.TrimRight(string(raw), "\r\n")
	if password == "" {
		return errors.New("empty password (pipe it: printf '%s\\n' 'secret' | pcd -hash-password)")
	}
	return writeHash(password, w)
}

func writeHash(password string, w io.Writer) error {
	if password == "" {
		return errors.New("empty password")
	}
	if len(password) > maxPasswordBytes {
		return fmt.Errorf("password is %d bytes; bcrypt accepts at most %d", len(password), maxPasswordBytes)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(hash))
	return err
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
	logPAMStatus()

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
