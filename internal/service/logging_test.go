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

// discardNotifier keeps tests from opening desktop dialogs. Tests that assert
// on notifications replace it with a fakeNotifier.
type discardNotifier struct{}

func (discardNotifier) Notify(context.Context, uint32, string, string, string, time.Duration) error {
	return nil
}

type notifyCall struct {
	uid     uint32
	title   string
	message string
	timeout time.Duration
}

type fakeNotifier struct {
	calls chan notifyCall
}

func newFakeNotifier() *fakeNotifier {
	return &fakeNotifier{calls: make(chan notifyCall, 8)}
}

func (f *fakeNotifier) Notify(_ context.Context, uid uint32, _ string, title, message string, timeout time.Duration) error {
	f.calls <- notifyCall{uid: uid, title: title, message: message, timeout: timeout}
	return nil
}

func (f *fakeNotifier) next(t *testing.T) notifyCall {
	t.Helper()
	select {
	case call := <-f.calls:
		return call
	case <-time.After(2 * time.Second):
		t.Fatal("no notification was sent")
		return notifyCall{}
	}
}

func (f *fakeNotifier) assertEmpty(t *testing.T) {
	t.Helper()
	select {
	case call := <-f.calls:
		t.Fatalf("unexpected notification: %+v", call)
	case <-time.After(100 * time.Millisecond):
	}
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
	svc := New(cfg, st, lm, "test")
	svc.notifier = discardNotifier{}
	return svc, st, logs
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

func TestCheckPAMDeniedOutsideWindow(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	minute := now.Hour()*60 + now.Minute()
	start, end := minute+2, minute+4
	if end > 1440 {
		start, end = minute-4, minute-2
	}
	svc, st, logs := newLoggingService(t, &fakeLogind{}, nil)
	acct, err := st.UpsertAccount(ctx, "kid", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceWindows(ctx, acct.ID, []store.Window{{
		AccountID:   acct.ID,
		Weekday:     int(now.Weekday()),
		StartMinute: start,
		EndMinute:   end,
		Enabled:     true,
	}}); err != nil {
		t.Fatal(err)
	}

	d, err := svc.CheckPAM(ctx, "kid")
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed {
		t.Fatalf("login outside the allowed window must be denied, got %+v", d)
	}
	line := logs.find("pam login denied")
	if !strings.Contains(line, "user=kid") || !strings.Contains(line, "reason=outside allowed hours") {
		t.Fatalf("unexpected off-window denial log: %s", line)
	}
}

func TestGracePeriodWarnsUser(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", UID: 1001, Service: "sddm"}}}
	svc, st, _ := newLoggingService(t, lm, func(cfg *config.Config) {
		cfg.Daemon.GraceSeconds = 60
		cfg.Daemon.OnExpiry = "terminate"
	})
	notifier := newFakeNotifier()
	svc.notifier = notifier
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(0), nil); err != nil {
		t.Fatal(err)
	}

	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	call := notifier.next(t)
	if call.uid != 1001 {
		t.Fatalf("notification sent to uid %d, want 1001", call.uid)
	}
	if call.timeout != 60*time.Second {
		t.Fatalf("notification timeout = %s, want 60s", call.timeout)
	}
	message := strings.ToLower(call.message)
	for _, want := range []string{"will be closed", "1 minute", "time budget is used up", "save your work"} {
		if !strings.Contains(message, want) {
			t.Fatalf("message %q missing %q", call.message, want)
		}
	}

	// Still inside the grace period: no second dialog.
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	notifier.assertEmpty(t)
}

func TestGracePeriodWarnsBeforeLock(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", UID: 1001, Service: "sddm"}}}
	svc, st, _ := newLoggingService(t, lm, func(cfg *config.Config) {
		cfg.Daemon.GraceSeconds = 30
		cfg.Daemon.OnExpiry = "lock"
	})
	notifier := newFakeNotifier()
	svc.notifier = notifier
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(0), nil); err != nil {
		t.Fatal(err)
	}

	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	call := notifier.next(t)
	if !strings.Contains(call.message, "will be locked") || !strings.Contains(call.message, "30 seconds") {
		t.Fatalf("unexpected lock warning: %q", call.message)
	}
}

func TestGraceZeroDoesNotWarn(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", UID: 1001, Service: "sddm"}}}
	svc, st, _ := newLoggingService(t, lm, func(cfg *config.Config) {
		cfg.Daemon.GraceSeconds = 0
	})
	notifier := newFakeNotifier()
	svc.notifier = notifier
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(0), nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	notifier.assertEmpty(t)
}

func TestSweepWarnsAboutAutologinSessionOnce(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", UID: 1001, Service: "gdm-autologin"}}}
	svc, st, logs := newLoggingService(t, lm, func(cfg *config.Config) {
		cfg.Daemon.GraceSeconds = 0
	})
	if _, err := st.UpsertAccount(ctx, "kid", true, nil, nil); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		if err := svc.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	line := logs.find("logged in automatically")
	if !strings.Contains(line, "user=kid") || !strings.Contains(line, "service=gdm-autologin") {
		t.Fatalf("unexpected autologin warning: %q", line)
	}
	if n := logs.count("logged in automatically"); n != 1 {
		t.Fatalf("autologin warning logged %d times, want 1", n)
	}

	// A password login afterwards must not repeat the warning.
	lm.sessions = []logind.Session{{ID: "c2", Username: "kid", UID: 1001, Service: "sddm"}}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("logged in automatically"); n != 1 {
		t.Fatalf("autologin warning repeated for a normal session: %d", n)
	}
}

func TestSweepDoesNotWarnForPasswordLogin(t *testing.T) {
	ctx := context.Background()
	lm := &fakeLogind{sessions: []logind.Session{{ID: "c1", Username: "kid", UID: 1001, Service: "gdm-password"}}}
	svc, st, logs := newLoggingService(t, lm, nil)
	if _, err := st.UpsertAccount(ctx, "kid", true, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := logs.count("logged in automatically"); n != 0 {
		t.Fatalf("unexpected autologin warning for a password login")
	}
}

func TestHumanDuration(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{30 * time.Second, "30 seconds"},
		{time.Second, "1 second"},
		{time.Minute, "1 minute"},
		{2 * time.Minute, "2 minutes"},
		{90 * time.Second, "1 minute 30 seconds"},
		{61 * time.Second, "1 minute 1 second"},
	}
	for _, tc := range cases {
		if got := humanDuration(tc.in); got != tc.want {
			t.Fatalf("humanDuration(%s) = %q, want %q", tc.in, got, tc.want)
		}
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
