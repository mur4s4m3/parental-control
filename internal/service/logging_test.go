package service

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mur4s4m3/parental-control/internal/config"
	"github.com/mur4s4m3/parental-control/internal/ipc"
	"github.com/mur4s4m3/parental-control/internal/logind"
	"github.com/mur4s4m3/parental-control/internal/store"
)

// fakeLogind is a logind.Manager that returns a mutable session list and
// records the enforcement calls the service makes.
type fakeLogind struct {
	sessions   []logind.Session
	terminated []string
	locked     []string
}

func (f *fakeLogind) ListSessions(context.Context) ([]logind.Session, error) {
	return f.sessions, nil
}

func (f *fakeLogind) TerminateSession(_ context.Context, id string) error {
	f.terminated = append(f.terminated, id)
	return nil
}

func (f *fakeLogind) LockSession(_ context.Context, id string) error {
	f.locked = append(f.locked, id)
	return nil
}

// captureHandler stores formatted slog records so tests can assert on the
// journal lines the service produces.
type captureHandler struct {
	mu    sync.Mutex
	lines []string
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Level.String())
	b.WriteString(" ")
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		fmt.Fprintf(&b, " %s=%v", a.Key, a.Value)
		return true
	})
	h.mu.Lock()
	h.lines = append(h.lines, b.String())
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureHandler) count(substr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, line := range h.lines {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

func (h *captureHandler) find(substr string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, line := range h.lines {
		if strings.Contains(line, substr) {
			return line
		}
	}
	return ""
}

func captureLogs(t *testing.T) *captureHandler {
	t.Helper()
	h := &captureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return h
}

// newLoggingService builds a service around lm with captured journal output.
func newLoggingService(t *testing.T, lm logind.Manager, tune func(*config.Config)) (*Service, *store.Store, *captureHandler) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Admin.Username = "admin"
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admin.PasswordHash = string(hash)
	if tune != nil {
		tune(cfg)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logs := captureLogs(t)
	return New(cfg, st, lm, "test"), st, logs
}

func TestSweepLogsSessionStartAndEnd(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", Service: "sddm", Seat: "seat0"}}}
	svc, st, logs := newLoggingService(t, lm, nil)
	if _, err := st.UpsertAccount(ctx, "kid", true, nil, nil); err != nil {
		t.Fatal(err)
	}

	// The first sweep establishes the baseline and must not claim that an
	// already-running session just started.
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("session started"); n != 0 {
		t.Fatalf("first sweep must not log session start, got %d", n)
	}

	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("session started"); n != 0 {
		t.Fatalf("unchanged session must not log again, got %d", n)
	}

	lm.sessions = nil
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	line := logs.find("session ended")
	if line == "" {
		t.Fatal("expected a session ended log line")
	}
	if !strings.Contains(line, "user=kid") || !strings.Contains(line, "session=c1") {
		t.Fatalf("session ended line lacks details: %s", line)
	}

	lm.sessions = []logind.Session{{ID: "c2", Username: "kid", Service: "ssh"}}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	line = logs.find("session started")
	if line == "" {
		t.Fatal("expected a session started log line")
	}
	if !strings.Contains(line, "user=kid") || !strings.Contains(line, "session=c2") {
		t.Fatalf("session started line lacks details: %s", line)
	}
}

func TestSweepLogsHeartbeat(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{
		{ID: "c1", Username: "kid", Service: "sddm"},
		{ID: "u1", Username: "someone-else", Service: "ssh"},
	}}
	svc, st, logs := newLoggingService(t, lm, nil)
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(60), nil); err != nil {
		t.Fatal(err)
	}

	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	heartbeat := logs.find("session heartbeat")
	if heartbeat == "" {
		t.Fatal("expected a session heartbeat")
	}
	for _, want := range []string{"sessions=2", "managed_sessions=1", "unmanaged_sessions=1", "online_accounts=1"} {
		if !strings.Contains(heartbeat, want) {
			t.Fatalf("heartbeat %q missing %q", heartbeat, want)
		}
	}
	active := logs.find("active user")
	if !strings.Contains(active, "user=kid") || !strings.Contains(active, "remaining_min=59") {
		t.Fatalf("unexpected active user line: %s", active)
	}

	// Within the interval there is no second heartbeat.
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("session heartbeat"); n != 1 {
		t.Fatalf("heartbeat repeated too early: %d", n)
	}

	// Once the interval elapses, the next sweep reports again.
	svc.lastStatusLog = time.Now().Add(-statusInterval - time.Minute)
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("session heartbeat"); n != 2 {
		t.Fatalf("expected heartbeat after interval, got %d", n)
	}

	// No sessions means no heartbeat chatter.
	lm.sessions = nil
	svc.lastStatusLog = time.Time{}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("session heartbeat"); n != 2 {
		t.Fatalf("idle heartbeat should be suppressed, got %d", n)
	}
}

func TestSweepWarnsWhenBudgetNearlyUsed(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", Service: "sddm"}}}
	svc, st, logs := newLoggingService(t, lm, nil)
	acct, err := st.UpsertAccount(ctx, "kid", true, intp(30), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUsage(ctx, acct.ID, time.Now().Format("2006-01-02"), 26*60); err != nil {
		t.Fatal(err)
	}

	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	line := logs.find("budget nearly used")
	if line == "" {
		t.Fatal("expected an expiry warning")
	}
	if !strings.Contains(line, "user=kid") || !strings.Contains(line, "remaining=") {
		t.Fatalf("warning lacks details: %s", line)
	}

	// The warning is logged once per crossing, not on every tick.
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("budget nearly used"); n != 1 {
		t.Fatalf("warning repeated: %d", n)
	}

	// Raising the budget clears the warning state; lowering it again crosses
	// the threshold a second time.
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(60), nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("budget nearly used"); n != 1 {
		t.Fatalf("warning should not repeat after budget increase: %d", n)
	}
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(30), nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("budget nearly used"); n != 2 {
		t.Fatalf("expected a second warning after re-crossing: %d", n)
	}
}

func TestSweepEnforcesAndLogsTermination(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", Service: "sddm"}}}
	svc, st, logs := newLoggingService(t, lm, func(cfg *config.Config) {
		cfg.Daemon.GraceSeconds = 0
		cfg.Daemon.OnExpiry = "terminate"
	})
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(0), nil); err != nil {
		t.Fatal(err)
	}

	// The first denied sweep starts the (zero-length) grace timer.
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(lm.terminated) != 0 {
		t.Fatalf("grace period must delay termination: %v", lm.terminated)
	}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(lm.terminated) != 1 || lm.terminated[0] != "c1" {
		t.Fatalf("expected session c1 to be terminated, got %v", lm.terminated)
	}
	if line := logs.find("session action applied"); !strings.Contains(line, "action=terminate") {
		t.Fatalf("unexpected action log: %s", line)
	}
	if line := logs.find("enforced session limit"); !strings.Contains(line, "action=terminate") {
		t.Fatalf("unexpected enforcement log: %s", line)
	}
}

func TestSweepEnforcesAndLogsLock(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", Service: "sddm"}}}
	svc, st, logs := newLoggingService(t, lm, func(cfg *config.Config) {
		cfg.Daemon.GraceSeconds = 0
		cfg.Daemon.OnExpiry = "lock"
	})
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(0), nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(lm.locked) != 1 || lm.locked[0] != "c1" {
		t.Fatalf("expected session c1 to be locked, got %v", lm.locked)
	}
	if len(lm.terminated) != 0 {
		t.Fatalf("lock mode must not terminate: %v", lm.terminated)
	}
	if line := logs.find("session action applied"); !strings.Contains(line, "action=lock") {
		t.Fatalf("unexpected action log: %s", line)
	}
}

func TestAdminTerminateLogs(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{
		{ID: "c1", Username: "kid", Service: "sddm"},
		{ID: "o1", Username: "someone-else", Service: "ssh"},
	}}
	svc, st, logs := newLoggingService(t, lm, nil)
	acct, err := st.UpsertAccount(ctx, "kid", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	login := svc.Admin(ctx, ipc.AdminRequest{Action: "login", Username: "admin", Password: "secret"})
	if !login.OK {
		t.Fatal("login failed")
	}
	resp := svc.Admin(ctx, ipc.AdminRequest{Action: "terminate", Token: login.Token, AccountID: acct.ID})
	if !resp.OK {
		t.Fatalf("terminate failed: %+v", resp)
	}
	if len(lm.terminated) != 1 || lm.terminated[0] != "c1" {
		t.Fatalf("expected only the managed account session to be terminated, got %v", lm.terminated)
	}
	line := logs.find("session terminated by admin")
	if !strings.Contains(line, "user=kid") || !strings.Contains(line, "session=c1") {
		t.Fatalf("unexpected admin termination log: %s", line)
	}
}

func TestCheckPAMDenialIsLogged(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{}
	svc, st, logs := newLoggingService(t, lm, nil)
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(0), nil); err != nil {
		t.Fatal(err)
	}
	d, err := svc.CheckPAM(ctx, "kid")
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed {
		t.Fatal("exhausted account must be denied")
	}
	line := logs.find("pam login denied")
	if !strings.Contains(line, "user=kid") || !strings.Contains(line, "reason=time budget exhausted") {
		t.Fatalf("unexpected PAM denial log: %s", line)
	}
}
