// Package ipc implements the two local control channels:
//
//   - PAM channel: line-based text protocol on a root-only Unix socket, used by
//     the C PAM module. Only uid 0 may connect.
//   - Admin channel: JSON requests on a socket owned by the unprivileged web
//     user, used by pcweb.
package ipc

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type PAMDecision struct {
	Allowed          bool
	RemainingSeconds int64
	Message          string
}

type PAMChecker interface {
	CheckPAM(ctx context.Context, username string) (PAMDecision, error)
}

type PAMServer struct {
	ln      net.Listener
	checker PAMChecker
}

func NewPAMServer(path string, checker PAMChecker) (*PAMServer, error) {
	if path == "" {
		return nil, fmt.Errorf("ipc: empty PAM socket path")
	}
	if ln, ok, err := systemdPAMListener(path); err != nil {
		return nil, err
	} else if ok {
		slog.Info("pam socket inherited from systemd socket activation", "path", path)
		return &PAMServer{ln: ln, checker: checker}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("ipc: create PAM socket directory: %w", err)
	}
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("ipc: listen %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, fmt.Errorf("ipc: chmod PAM socket: %w", err)
	}
	return &PAMServer{ln: ln, checker: checker}, nil
}

// systemdPAMListener returns a listener passed by systemd socket activation
// (LISTEN_PID/LISTEN_FDS). It accepts the fd when systemd named it for the PAM
// socket or when there is exactly one fd and no names were provided. This lets
// systemd own the socket node so restarts do not create a connect window.
func systemdPAMListener(path string) (net.Listener, bool, error) {
	pidStr := os.Getenv("LISTEN_PID")
	fdsStr := os.Getenv("LISTEN_FDS")
	if pidStr == "" || fdsStr == "" {
		return nil, false, nil
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid != os.Getpid() {
		return nil, false, nil
	}
	n, err := strconv.Atoi(fdsStr)
	if err != nil || n <= 0 {
		return nil, false, nil
	}
	names := strings.Fields(os.Getenv("LISTEN_FDNAMES"))
	fd := -1
	for i := 0; i < n; i++ {
		name := ""
		if i < len(names) {
			name = names[i]
		}
		if name == "parental-control-pam.socket" || name == filepath.Base(path) || name == path || (name == "" && n == 1) {
			fd = 3 + i
			break
		}
	}
	if fd < 0 {
		return nil, false, nil
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		return nil, false, fmt.Errorf("ipc: systemd activation fd %d is invalid", fd)
	}
	ln, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return nil, false, fmt.Errorf("ipc: inherit systemd listener: %w", err)
	}
	return ln, true, nil
}

func (s *PAMServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		s.ln.Close()
	}()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(ctx, conn)
	}
}

func (s *PAMServer) Close() error { return s.ln.Close() }

func (s *PAMServer) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	uid, err := peerUID(unixConn)
	if err != nil {
		slog.Warn("pam socket: cannot read peer credentials", "err", err)
		return
	}
	if uid != 0 {
		slog.Warn("pam socket: rejected non-root peer", "uid", uid)
		return
	}

	line, err := bufio.NewReaderSize(conn, 512).ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(line)
	if len(fields) != 2 || fields[0] != "CHECK" {
		fmt.Fprintln(conn, "DENY malformed request")
		return
	}
	username := fields[1]

	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	decision, err := s.checker.CheckPAM(checkCtx, username)
	if err != nil {
		slog.Error("pam check failed", "user", username, "err", err)
		fmt.Fprintln(conn, "DENY backend error")
		return
	}
	msg := sanitizeMessage(decision.Message)
	if decision.Allowed {
		fmt.Fprintf(conn, "ALLOW %d %s\n", decision.RemainingSeconds, msg)
		slog.Info("pam allow", "user", username, "remaining_s", decision.RemainingSeconds)
		return
	}
	fmt.Fprintf(conn, "DENY %s\n", msg)
	slog.Info("pam deny", "user", username, "reason", msg)
}

func removeStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("ipc: %s exists and is not a socket", path)
	}
	// Refuse to unlink a socket that is still served by another process.
	if conn, err := net.DialTimeout("unix", path, 200*time.Millisecond); err == nil {
		conn.Close()
		return fmt.Errorf("ipc: another process is already listening on %s", path)
	}
	return os.Remove(path)
}

func sanitizeMessage(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if strings.TrimSpace(s) == "" {
		return "denied"
	}
	return s
}
