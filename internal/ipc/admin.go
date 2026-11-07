package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

// AdminRequest is one request/response exchange with the root daemon.
type AdminRequest struct {
	Token     string        `json:"token,omitempty"`
	Action    string        `json:"action"`
	Username  string        `json:"username,omitempty"`
	Password  string        `json:"password,omitempty"`
	Account   *AccountInput `json:"account,omitempty"`
	Windows   []WindowInput `json:"windows,omitempty"`
	AccountID int64         `json:"account_id,omitempty"`
	Days      int           `json:"days,omitempty"`
}

type AccountInput struct {
	Username      string `json:"username"`
	Enabled       bool   `json:"enabled"`
	DailyMinutes  *int   `json:"daily_minutes"`
	WeeklyMinutes *int   `json:"weekly_minutes"`
}

type WindowInput struct {
	Weekday     int  `json:"weekday"`
	StartMinute int  `json:"start_minute"`
	EndMinute   int  `json:"end_minute"`
	Enabled     bool `json:"enabled"`
}

type UsageView struct {
	Day     string `json:"day"`
	Seconds int64  `json:"seconds"`
}

type AccountView struct {
	ID               int64         `json:"id"`
	Username         string        `json:"username"`
	Enabled          bool          `json:"enabled"`
	DailyMinutes     *int          `json:"daily_minutes"`
	WeeklyMinutes    *int          `json:"weekly_minutes"`
	TodaySeconds     int64         `json:"today_seconds"`
	WeekSeconds      int64         `json:"week_seconds"`
	RemainingSeconds int64         `json:"remaining_seconds"`
	HasLimit         bool          `json:"has_limit"`
	Windows          []WindowInput `json:"windows"`
	RecentUsage      []UsageView   `json:"recent_usage"`
	ActiveSessions   int           `json:"active_sessions"`
}

type StatusView struct {
	Version         string `json:"version"`
	UptimeSeconds   int64  `json:"uptime_seconds"`
	ManagedAccounts int    `json:"managed_accounts"`
	ActiveSessions  int    `json:"active_sessions"`
	TickSeconds     int    `json:"tick_seconds"`
	OnExpiry        string `json:"on_expiry"`
}

type AdminResponse struct {
	OK       bool          `json:"ok"`
	Error    string        `json:"error,omitempty"`
	Token    string        `json:"token,omitempty"`
	Accounts []AccountView `json:"accounts,omitempty"`
	Usage    []UsageView   `json:"usage,omitempty"`
	Status   *StatusView   `json:"status,omitempty"`
}

type AdminHandler interface {
	Admin(ctx context.Context, req AdminRequest) AdminResponse
}

type AdminServer struct {
	ln      net.Listener
	handler AdminHandler
	uid     uint32
}

// NewAdminServer listens on path and only accepts connections from root or the
// configured unprivileged web user.
func NewAdminServer(path, webUser string, handler AdminHandler) (*AdminServer, error) {
	if path == "" {
		return nil, fmt.Errorf("ipc: empty admin socket path")
	}
	u, err := user.Lookup(webUser)
	if err != nil {
		return nil, fmt.Errorf("ipc: look up web user %q: %w", webUser, err)
	}
	uid64, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("ipc: parse uid for %q: %w", webUser, err)
	}
	gid64, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("ipc: parse gid for %q: %w", webUser, err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("ipc: create admin socket directory: %w", err)
	}
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("ipc: listen %s: %w", path, err)
	}
	// The socket is owned by the unprivileged web user; root can always connect.
	if err := os.Chown(path, int(uid64), int(gid64)); err != nil {
		slog.Warn("ipc: cannot chown admin socket; pcweb may be unable to connect", "path", path, "err", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, fmt.Errorf("ipc: chmod admin socket: %w", err)
	}
	return &AdminServer{ln: ln, handler: handler, uid: uint32(uid64)}, nil
}

func (s *AdminServer) Serve(ctx context.Context) error {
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

func (s *AdminServer) Close() error { return s.ln.Close() }

func (s *AdminServer) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if unixConn, ok := conn.(*net.UnixConn); ok {
		uid, err := peerUID(unixConn)
		if err != nil {
			slog.Warn("admin socket: cannot read peer credentials", "err", err)
			return
		}
		if uid != 0 && uid != s.uid {
			slog.Warn("admin socket: rejected peer", "uid", uid)
			return
		}
	}

	var req AdminRequest
	dec := json.NewDecoder(io.LimitReader(conn, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeAdminResponse(conn, AdminResponse{Error: "malformed request"})
		return
	}
	resp := s.handler.Admin(ctx, req)
	writeAdminResponse(conn, resp)
}

func writeAdminResponse(conn net.Conn, resp AdminResponse) {
	_ = json.NewEncoder(conn).Encode(resp)
}
