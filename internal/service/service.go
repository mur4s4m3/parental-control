// Package service wires the store, policy engine and logind into the operations
// exposed to PAM and to the admin UI.
package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mur4s4m3/parental-control/internal/auth"
	"github.com/mur4s4m3/parental-control/internal/config"
	"github.com/mur4s4m3/parental-control/internal/ipc"
	"github.com/mur4s4m3/parental-control/internal/logind"
	"github.com/mur4s4m3/parental-control/internal/notify"
	"github.com/mur4s4m3/parental-control/internal/policy"
	"github.com/mur4s4m3/parental-control/internal/sdnotify"
	"github.com/mur4s4m3/parental-control/internal/store"
)

type Service struct {
	cfg      *config.Config
	store    *store.Store
	logind   logind.Manager
	version  string
	sessions *auth.Sessions
	started  time.Time

	lastTick time.Time
	expiring map[int64]time.Time

	knownSessions   map[string]logind.Session
	sessionsSeen    bool
	lastStatusLog   time.Time
	lowBudgetWarned map[int64]bool
	notifier        notify.Notifier
	autologinWarned map[int64]bool
}

// Log cadence and thresholds for the journal.
const (
	// statusInterval controls the "who is logged in" heartbeat.
	statusInterval = 5 * time.Minute
	// expiryWarning is how much budget must remain before warning that the
	// session is about to run out.
	expiryWarning = 5 * time.Minute
)

func New(cfg *config.Config, st *store.Store, lm logind.Manager, version string) *Service {
	return &Service{
		cfg:             cfg,
		store:           st,
		logind:          lm,
		version:         version,
		sessions:        auth.New(cfg.SessionTTL()),
		started:         time.Now(),
		expiring:        map[int64]time.Time{},
		knownSessions:   map[string]logind.Session{},
		lowBudgetWarned: map[int64]bool{},
		notifier:        notify.New(),
		autologinWarned: map[int64]bool{},
	}
}

// CheckPAM is called by the C PAM module during account management.
// Unknown (unmanaged) accounts are allowed: only accounts explicitly added in
// the admin UI are restricted, so system accounts cannot be locked out.
func (s *Service) CheckPAM(ctx context.Context, username string) (ipc.PAMDecision, error) {
	username = strings.TrimSpace(username)
	acct, ok, err := s.store.GetAccount(ctx, username)
	if err != nil {
		return ipc.PAMDecision{}, err
	}
	if !ok {
		slog.Debug("pam check: unmanaged account", "user", username)
		return ipc.PAMDecision{Allowed: true, Message: "unmanaged account"}, nil
	}
	d, err := s.evaluate(ctx, acct, time.Now())
	if err != nil {
		return ipc.PAMDecision{}, err
	}
	remaining := int64(0)
	if d.HasLimit {
		remaining = int64(d.Remaining / time.Second)
	}
	if d.Allowed {
		attrs := []any{"user", username, "reason", d.Reason}
		if d.HasLimit {
			attrs = append(attrs, "remaining_s", remaining)
		}
		slog.Info("pam login allowed", attrs...)
	} else {
		slog.Warn("pam login denied", "user", username, "reason", d.Reason)
	}
	return ipc.PAMDecision{Allowed: d.Allowed, RemainingSeconds: remaining, Message: d.Reason}, nil
}

// Run reconciles logind sessions and enforces budgets until ctx is cancelled.
func (s *Service) Run(ctx context.Context) error {
	// Ping the watchdog independently of sweeps so a slow sweep does not look
	// like a hung daemon. The systemd WatchdogSec must stay above this.
	watchdog := time.NewTicker(15 * time.Second)
	defer watchdog.Stop()
	if !s.cfg.Logind.Enabled {
		slog.Warn("logind enforcement disabled; only login-time PAM checks are active")
		sdnotify.Watchdog()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-watchdog.C:
				sdnotify.Watchdog()
			}
		}
	}
	s.lastTick = time.Now()
	ticker := time.NewTicker(s.cfg.Tick())
	defer ticker.Stop()
	// A failed sweep is retried every tick; log only transitions so an
	// unavailable logind does not fill the journal with one line per tick.
	var lastErr string
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-watchdog.C:
			sdnotify.Watchdog()
		case <-ticker.C:
			err := s.Sweep(ctx)
			// A sweep that returned (even with an error) means the daemon is
			// alive and made progress; the watchdog is about liveness, not
			// correctness. systemd restarts a hung daemon, not a busy one.
			sdnotify.Watchdog()
			switch {
			case err == nil:
				if lastErr != "" {
					slog.Info("logind sweep recovered")
					lastErr = ""
				}
			case err.Error() != lastErr:
				slog.Error("logind sweep failed", "err", err)
				lastErr = err.Error()
			default:
				slog.Debug("logind sweep still failing", "err", err)
			}
		}
	}
}

// Sweep accounts elapsed time for every managed account with at least one active
// session, then applies grace and enforcement.
func (s *Service) Sweep(ctx context.Context) error {
	now := time.Now()
	elapsed := now.Sub(s.lastTick)
	tick := s.cfg.Tick()
	if s.lastTick.IsZero() || elapsed <= 0 || elapsed > 5*tick {
		// Cap after suspend/clock jumps so one tick cannot consume the budget.
		elapsed = tick
	}
	s.lastTick = now

	sessions, err := s.logind.ListSessions(ctx)
	if err != nil {
		return fmt.Errorf("list logind sessions: %w", err)
	}

	byAccount := make(map[int64][]logind.Session)
	current := make(map[string]logind.Session)
	records := make([]store.Session, 0, len(sessions))
	for _, sess := range sessions {
		acct, ok, err := s.store.GetAccount(ctx, sess.Username)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		byAccount[acct.ID] = append(byAccount[acct.ID], sess)
		current[sess.ID] = sess
		records = append(records, store.Session{
			ID:        sess.ID,
			AccountID: acct.ID,
			Service:   sess.Service,
		})
	}
	if err := s.store.ReconcileSessions(ctx, records); err != nil {
		return fmt.Errorf("reconcile sessions: %w", err)
	}
	s.logSessionChanges(current)

	// Drop grace timers for accounts that no longer have a session.
	for accountID := range s.expiring {
		if len(byAccount[accountID]) == 0 {
			delete(s.expiring, accountID)
		}
	}

	day := now.Format("2006-01-02")
	states := make([]accountState, 0, len(byAccount))
	for accountID, accountSessions := range byAccount {
		acct, ok, err := s.store.GetAccountByID(ctx, accountID)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := s.store.AddUsage(ctx, accountID, day, int64(elapsed/time.Second)); err != nil {
			return fmt.Errorf("record usage: %w", err)
		}
		s.warnAutologinSessions(acct, accountSessions)
		d, err := s.evaluate(ctx, acct, now)
		if err != nil {
			return err
		}
		states = append(states, accountState{acct: acct, sessions: accountSessions, decision: d})
		if d.Allowed {
			delete(s.expiring, accountID)
			s.warnLowBudget(acct, d)
			continue
		}

		firstDenied, seen := s.expiring[accountID]
		if !seen {
			s.expiring[accountID] = now
			slog.Warn("session over limit; grace period started",
				"user", acct.Username,
				"sessions", len(accountSessions),
				"reason", d.Reason,
				"grace_s", int(s.cfg.Grace()/time.Second))
			_ = s.store.Audit(ctx, &accountID, "limit_reached", d.Reason)
			if s.cfg.Grace() > 0 {
				go s.warnExpiry(ctx, acct, accountSessions, d.Reason)
			}
			continue
		}
		if now.Sub(firstDenied) < s.cfg.Grace() {
			continue
		}
		if err := s.enforce(ctx, acct, accountSessions, d.Reason); err != nil {
			slog.Error("enforcement failed", "user", acct.Username, "err", err)
			continue
		}
		delete(s.expiring, accountID)
		delete(s.lowBudgetWarned, accountID)
		detail := fmt.Sprintf("%s: %s", s.cfg.Daemon.OnExpiry, d.Reason)
		_ = s.store.Audit(ctx, &accountID, "enforced", detail)
		slog.Warn("enforced session limit",
			"user", acct.Username,
			"action", s.cfg.Daemon.OnExpiry,
			"sessions", len(accountSessions),
			"reason", d.Reason)
	}
	s.logStatus(ctx, now, states, len(sessions))
	return nil
}

type accountState struct {
	acct     store.Account
	sessions []logind.Session
	decision policy.Decision
}

// warnLowBudget logs once when an account enters the last minutes of its
// budget. The flag clears when the remaining time grows again (new day or an
// admin increase), so there is one warning per crossing.
func (s *Service) warnLowBudget(acct store.Account, d policy.Decision) {
	if !d.HasLimit || d.Remaining > expiryWarning {
		delete(s.lowBudgetWarned, acct.ID)
		return
	}
	if s.lowBudgetWarned[acct.ID] {
		return
	}
	s.lowBudgetWarned[acct.ID] = true
	slog.Warn("session budget nearly used; enforcement follows when it reaches zero",
		"user", acct.Username,
		"remaining", d.Remaining.Round(time.Second))
}

// logSessionChanges reports logind sessions that appeared or disappeared since
// the previous sweep. The first sweep only records the baseline.
func (s *Service) logSessionChanges(current map[string]logind.Session) {
	for id, sess := range current {
		if _, ok := s.knownSessions[id]; ok {
			continue
		}
		if s.sessionsSeen {
			slog.Info("session started", logindAttrs(sess)...)
		}
	}
	for id, sess := range s.knownSessions {
		if _, ok := current[id]; ok {
			continue
		}
		slog.Info("session ended", logindAttrs(sess)...)
	}
	s.knownSessions = current
	s.sessionsSeen = true
}

func logindAttrs(sess logind.Session) []any {
	attrs := []any{"user", sess.Username, "session", sess.ID}
	if sess.Service != "" {
		attrs = append(attrs, "service", sess.Service)
	}
	if sess.Seat != "" {
		attrs = append(attrs, "seat", sess.Seat)
	}
	return attrs
}

// logStatus writes a heartbeat every statusInterval listing who is logged in
// and how much budget the managed accounts have left. allSessions is the total
// number of logind sessions, including unmanaged accounts.
func (s *Service) logStatus(ctx context.Context, now time.Time, states []accountState, allSessions int) {
	if allSessions == 0 {
		return
	}
	if !s.lastStatusLog.IsZero() && now.Sub(s.lastStatusLog) < statusInterval {
		return
	}
	s.lastStatusLog = now
	managedSessions := 0
	for _, st := range states {
		managedSessions += len(st.sessions)
	}
	slog.Info("session heartbeat",
		"sessions", allSessions,
		"managed_sessions", managedSessions,
		"unmanaged_sessions", allSessions-managedSessions,
		"online_accounts", len(states))
	for _, st := range states {
		rules, err := s.rulesFor(ctx, st.acct, now)
		if err != nil {
			slog.Warn("session heartbeat: cannot read usage", "user", st.acct.Username, "err", err)
			continue
		}
		attrs := []any{
			"user", st.acct.Username,
			"sessions", len(st.sessions),
			"today_min", int64(rules.TodayUsed / time.Minute),
			"week_min", int64(rules.WeekUsed / time.Minute),
		}
		if st.decision.HasLimit {
			attrs = append(attrs, "remaining_min", int64(st.decision.Remaining/time.Minute))
		} else {
			attrs = append(attrs, "remaining_min", "unlimited")
		}
		slog.Info("active user", attrs...)
	}
}

// warnAutologinSessions explains once per account why an off-hours login can
// still succeed: sessions created by gdm-autologin/lightdm-autologin never pass
// through the common-account stack, so PAM cannot deny them.
func (s *Service) warnAutologinSessions(acct store.Account, sessions []logind.Session) {
	service := ""
	for _, sess := range sessions {
		if isAutologinService(sess.Service) {
			service = sess.Service
			break
		}
	}
	if service == "" {
		delete(s.autologinWarned, acct.ID)
		return
	}
	if s.autologinWarned[acct.ID] {
		return
	}
	s.autologinWarned[acct.ID] = true
	slog.Warn("managed account was logged in automatically; the PAM login check does not cover autologin services",
		"user", acct.Username, "service", service,
		"effect", "the session is allowed and then terminated or locked after the grace period",
		"fix", "disable automatic login or wire that PAM service with install.sh --enable-pam")
}

func isAutologinService(service string) bool {
	return strings.Contains(strings.ToLower(service), "autologin")
}

// warnExpiry shows a desktop dialog explaining the upcoming enforcement. It
// runs in the background so a slow or missing desktop session cannot block the
// sweep. Only called when the grace period is longer than zero.
func (s *Service) warnExpiry(ctx context.Context, acct store.Account, sessions []logind.Session, reason string) {
	grace := s.cfg.Grace()
	if grace <= 0 {
		return
	}
	var uid uint32
	for _, sess := range sessions {
		if sess.UID != 0 {
			uid = sess.UID
			break
		}
	}
	if uid == 0 {
		return
	}
	action := "closed"
	if s.cfg.Daemon.OnExpiry == "lock" {
		action = "locked"
	}
	message := fmt.Sprintf("This session will be %s in %s because %s.\n\nSave your work now.",
		action, humanDuration(grace), expiryReasonText(reason))
	if err := s.notifier.Notify(context.WithoutCancel(ctx), uid, acct.Username,
		"Parental control", message, grace); err != nil {
		slog.Debug("expiry notice not delivered", "user", acct.Username, "err", err)
		return
	}
	slog.Info("expiry notice shown", "user", acct.Username,
		"action", action, "grace_s", int(grace/time.Second))
}

func expiryReasonText(reason string) string {
	switch reason {
	case "outside allowed hours":
		return "the allowed hours have ended"
	case "time budget exhausted":
		return "the time budget is used up"
	case "account is disabled":
		return "the account is disabled"
	default:
		return reason
	}
}

func humanDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		seconds := int(d / time.Second)
		if seconds == 1 {
			return "1 second"
		}
		return fmt.Sprintf("%d seconds", seconds)
	}
	minutes := int(d / time.Minute)
	seconds := int((d % time.Minute) / time.Second)
	var b strings.Builder
	if minutes == 1 {
		b.WriteString("1 minute")
	} else {
		fmt.Fprintf(&b, "%d minutes", minutes)
	}
	if seconds > 0 {
		if seconds == 1 {
			b.WriteString(" 1 second")
		} else {
			fmt.Fprintf(&b, " %d seconds", seconds)
		}
	}
	return b.String()
}

func (s *Service) enforce(ctx context.Context, acct store.Account, sessions []logind.Session, reason string) error {
	action := "terminate"
	if s.cfg.Daemon.OnExpiry == "lock" {
		action = "lock"
	}
	var errs []error
	for _, sess := range sessions {
		var err error
		if action == "lock" {
			err = s.logind.LockSession(ctx, sess.ID)
		} else {
			err = s.logind.TerminateSession(ctx, sess.ID)
		}
		if err != nil {
			slog.Error("session action failed",
				"action", action,
				"user", acct.Username,
				"session", sess.ID,
				"err", err)
			errs = append(errs, err)
			continue
		}
		slog.Info("session action applied",
			"action", action,
			"user", acct.Username,
			"session", sess.ID,
			"service", sess.Service,
			"reason", reason)
	}
	return errors.Join(errs...)
}

func (s *Service) evaluate(ctx context.Context, acct store.Account, now time.Time) (policy.Decision, error) {
	rules, err := s.rulesFor(ctx, acct, now)
	if err != nil {
		return policy.Decision{}, err
	}
	return policy.Evaluate(now, rules), nil
}

func (s *Service) rulesFor(ctx context.Context, acct store.Account, now time.Time) (policy.Rules, error) {
	windows, err := s.store.WindowsFor(ctx, acct.ID)
	if err != nil {
		return policy.Rules{}, err
	}
	rules := policy.Rules{Enabled: acct.Enabled}
	for _, w := range windows {
		rules.Windows = append(rules.Windows, policy.Window{
			Weekday:     w.Weekday,
			StartMinute: w.StartMinute,
			EndMinute:   w.EndMinute,
			Enabled:     w.Enabled,
		})
	}
	if acct.DailyMinutes != nil {
		limit := time.Duration(*acct.DailyMinutes) * time.Minute
		rules.DailyLimit = &limit
	}
	if acct.WeeklyMinutes != nil {
		limit := time.Duration(*acct.WeeklyMinutes) * time.Minute
		rules.WeeklyLimit = &limit
	}

	today := now.Format("2006-01-02")
	weekStart := startOfWeek(now).Format("2006-01-02")
	usage, err := s.store.UsageSince(ctx, acct.ID, weekStart)
	if err != nil {
		return policy.Rules{}, err
	}
	var weekSeconds, todaySeconds int64
	for _, u := range usage {
		weekSeconds += u.Seconds
		if u.Day == today {
			todaySeconds = u.Seconds
		}
	}
	rules.TodayUsed = time.Duration(todaySeconds) * time.Second
	rules.WeekUsed = time.Duration(weekSeconds) * time.Second
	return rules, nil
}

func startOfWeek(now time.Time) time.Time {
	offset := (int(now.Weekday()) + 6) % 7 // Monday = 0
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -offset)
}

// Admin implements ipc.AdminHandler.
func (s *Service) Admin(ctx context.Context, req ipc.AdminRequest) ipc.AdminResponse {
	switch req.Action {
	case "login":
		return s.adminLogin(req)
	case "logout":
		s.sessions.Delete(req.Token)
		return ok()
	}
	if !s.sessions.Valid(req.Token) {
		return fail("unauthorized")
	}
	switch req.Action {
	case "list":
		accounts, status, err := s.list(ctx)
		if err != nil {
			return fail(err.Error())
		}
		return ipc.AdminResponse{OK: true, Accounts: accounts, Status: status}
	case "upsert_account":
		return s.adminUpsertAccount(ctx, req)
	case "set_windows":
		return s.adminSetWindows(ctx, req)
	case "terminate":
		return s.adminTerminate(ctx, req)
	default:
		return fail("unknown action")
	}
}

func (s *Service) adminLogin(req ipc.AdminRequest) ipc.AdminResponse {
	if req.Username != s.cfg.Admin.Username {
		return fail("invalid credentials")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(s.cfg.Admin.PasswordHash), []byte(req.Password)); err != nil {
		return fail("invalid credentials")
	}
	token, err := s.sessions.Create(req.Username)
	if err != nil {
		return fail("cannot create session")
	}
	return ipc.AdminResponse{OK: true, Token: token}
}

func (s *Service) adminUpsertAccount(ctx context.Context, req ipc.AdminRequest) ipc.AdminResponse {
	if req.Account == nil {
		return fail("account is required")
	}
	name := strings.TrimSpace(req.Account.Username)
	if err := validateUsername(name); err != nil {
		return fail(err.Error())
	}
	if req.Account.DailyMinutes != nil && *req.Account.DailyMinutes < 0 {
		return fail("daily_minutes must not be negative")
	}
	if req.Account.WeeklyMinutes != nil && *req.Account.WeeklyMinutes < 0 {
		return fail("weekly_minutes must not be negative")
	}
	acct, err := s.store.UpsertAccount(ctx, name, req.Account.Enabled, req.Account.DailyMinutes, req.Account.WeeklyMinutes)
	if err != nil {
		return fail(err.Error())
	}
	detail := fmt.Sprintf("enabled=%t daily=%v weekly=%v", acct.Enabled, ptrInt(acct.DailyMinutes), ptrInt(acct.WeeklyMinutes))
	_ = s.store.Audit(ctx, &acct.ID, "account_updated", detail)
	return ok()
}

func (s *Service) adminSetWindows(ctx context.Context, req ipc.AdminRequest) ipc.AdminResponse {
	acct, found, err := s.store.GetAccountByID(ctx, req.AccountID)
	if err != nil {
		return fail(err.Error())
	}
	if !found {
		return fail("account not found")
	}
	windows := make([]store.Window, 0, len(req.Windows))
	for _, w := range req.Windows {
		if w.Weekday < 0 || w.Weekday > 6 {
			return fail("weekday must be between 0 and 6")
		}
		if w.StartMinute < 0 || w.StartMinute > 1439 || w.EndMinute < 1 || w.EndMinute > 1440 {
			return fail("invalid window minutes")
		}
		if w.StartMinute == w.EndMinute {
			return fail("window start and end must differ")
		}
		windows = append(windows, store.Window{
			AccountID:   acct.ID,
			Weekday:     w.Weekday,
			StartMinute: w.StartMinute,
			EndMinute:   w.EndMinute,
			Enabled:     w.Enabled,
		})
	}
	if err := s.store.ReplaceWindows(ctx, acct.ID, windows); err != nil {
		return fail(err.Error())
	}
	_ = s.store.Audit(ctx, &acct.ID, "windows_updated", fmt.Sprintf("%d windows", len(windows)))
	return ok()
}

func (s *Service) adminTerminate(ctx context.Context, req ipc.AdminRequest) ipc.AdminResponse {
	acct, found, err := s.store.GetAccountByID(ctx, req.AccountID)
	if err != nil {
		return fail(err.Error())
	}
	if !found {
		return fail("account not found")
	}
	sessions, err := s.logind.ListSessions(ctx)
	if err != nil {
		return fail(err.Error())
	}
	terminated := 0
	for _, sess := range sessions {
		if sess.Username != acct.Username {
			continue
		}
		if err := s.logind.TerminateSession(ctx, sess.ID); err != nil {
			slog.Error("admin termination failed",
				"user", acct.Username,
				"session", sess.ID,
				"err", err)
			return fail(err.Error())
		}
		terminated++
		slog.Info("session terminated by admin",
			"user", acct.Username,
			"session", sess.ID,
			"service", sess.Service)
	}
	_ = s.store.Audit(ctx, &acct.ID, "terminated_by_admin", fmt.Sprintf("%d sessions", terminated))
	return ok()
}

func (s *Service) list(ctx context.Context) ([]ipc.AccountView, *ipc.StatusView, error) {
	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return nil, nil, err
	}
	counts, err := s.store.ActiveSessionCounts(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	views := make([]ipc.AccountView, 0, len(accounts))
	totalActive := 0
	for _, acct := range accounts {
		rules, err := s.rulesFor(ctx, acct, now)
		if err != nil {
			return nil, nil, err
		}
		decision := policy.Evaluate(now, rules)
		windows, err := s.store.WindowsFor(ctx, acct.ID)
		if err != nil {
			return nil, nil, err
		}
		view := ipc.AccountView{
			ID:             acct.ID,
			Username:       acct.Username,
			Enabled:        acct.Enabled,
			DailyMinutes:   acct.DailyMinutes,
			WeeklyMinutes:  acct.WeeklyMinutes,
			TodaySeconds:   int64(rules.TodayUsed / time.Second),
			WeekSeconds:    int64(rules.WeekUsed / time.Second),
			HasLimit:       decision.HasLimit,
			ActiveSessions: counts[acct.ID],
			RecentUsage:    s.recentUsage(ctx, acct.ID, now),
		}
		if decision.HasLimit {
			view.RemainingSeconds = int64(decision.Remaining / time.Second)
		}
		for _, w := range windows {
			view.Windows = append(view.Windows, ipc.WindowInput{
				Weekday:     w.Weekday,
				StartMinute: w.StartMinute,
				EndMinute:   w.EndMinute,
				Enabled:     w.Enabled,
			})
		}
		totalActive += counts[acct.ID]
		views = append(views, view)
	}
	status := &ipc.StatusView{
		Version:         s.version,
		UptimeSeconds:   int64(time.Since(s.started) / time.Second),
		ManagedAccounts: len(accounts),
		ActiveSessions:  totalActive,
		TickSeconds:     s.cfg.Daemon.TickSeconds,
		OnExpiry:        s.cfg.Daemon.OnExpiry,
	}
	return views, status, nil
}

func (s *Service) recentUsage(ctx context.Context, accountID int64, now time.Time) []ipc.UsageView {
	from := now.AddDate(0, 0, -6).Format("2006-01-02")
	usage, err := s.store.UsageSince(ctx, accountID, from)
	if err != nil {
		return nil
	}
	byDay := make(map[string]int64, len(usage))
	for _, u := range usage {
		byDay[u.Day] = u.Seconds
	}
	out := make([]ipc.UsageView, 0, 7)
	for i := 6; i >= 0; i-- {
		day := now.AddDate(0, 0, -i).Format("2006-01-02")
		out = append(out, ipc.UsageView{Day: day, Seconds: byDay[day]})
	}
	return out
}

var usernameRE = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

func validateUsername(name string) error {
	if !usernameRE.MatchString(name) {
		return errors.New("invalid username")
	}
	if name == "root" {
		return errors.New("root cannot be managed")
	}
	return nil
}

func ok() ipc.AdminResponse { return ipc.AdminResponse{OK: true} }

func fail(msg string) ipc.AdminResponse { return ipc.AdminResponse{Error: msg} }

func ptrInt(v *int) any {
	if v == nil {
		return "unlimited"
	}
	return *v
}
