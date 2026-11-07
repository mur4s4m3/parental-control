// Package webui is the unprivileged admin UI. It contains no policy logic and
// no database access: every operation goes through the daemon's admin socket.
package webui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mur4s4m3/parental-control/internal/config"
	"github.com/mur4s4m3/parental-control/internal/ipc"
)

//go:embed templates/*.html static/*
var files embed.FS

type Server struct {
	cfg     *config.Web
	client  ipc.AdminClient
	tmpl    *templateSet
	secure  bool
	limiter *loginLimiter
}

func New(cfg *config.Web) (*Server, error) {
	tmpl, err := newTemplateSet()
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:     cfg,
		client:  ipc.AdminClient{Path: cfg.AdminSocket},
		tmpl:    tmpl,
		secure:  cfg.TLSCert != "",
		limiter: newLoginLimiter(10, 5*time.Minute),
	}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	staticFS, err := fs.Sub(files, "static")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginPost)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /", s.dashboard)
	mux.HandleFunc("POST /accounts", s.upsertAccount)
	mux.HandleFunc("POST /accounts/{id}/windows", s.setWindows)
	mux.HandleFunc("POST /accounts/{id}/terminate", s.terminate)
	return securityHeaders(mux)
}

func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	var err error
	if s.cfg.TLSCert != "" {
		err = srv.ListenAndServeTLS(s.cfg.TLSCert, s.cfg.TLSKey)
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type loginData struct {
	CSRF  string
	Error string
}

type dashboardData struct {
	CSRF     string
	Error    string
	Message  string
	Status   *ipc.StatusView
	Accounts []accountPage
}

type accountPage struct {
	View          ipc.AccountView
	Days          []dayRow
	RemainingText string
	TodayText     string
	WeekText      string
	DailyValue    string
	WeeklyValue   string
	Recent        []usageRow
}

type dayRow struct {
	Weekday int
	Label   string
	Start   string
	End     string
}

type usageRow struct {
	Label string
	Used  string
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if token := sessionToken(r); token != "" {
		if resp, err := s.client.Do(r.Context(), ipc.AdminRequest{Action: "list", Token: token}); err == nil && resp.OK {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	data := loginData{CSRF: s.ensureCSRF(w, r)}
	s.render(w, http.StatusOK, "login", data)
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if !s.limiter.allow(clientIP(r), time.Now()) {
		s.render(w, http.StatusTooManyRequests, "login", loginData{CSRF: s.ensureCSRF(w, r), Error: "too many attempts; wait a few minutes"})
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	resp, err := s.client.Do(r.Context(), ipc.AdminRequest{
		Action:   "login",
		Username: r.PostFormValue("username"),
		Password: r.PostFormValue("password"),
	})
	if err != nil {
		slog.Error("admin login request failed", "err", err)
		s.render(w, http.StatusBadGateway, "login", loginData{CSRF: s.ensureCSRF(w, r), Error: "daemon unavailable"})
		return
	}
	if !resp.OK {
		s.render(w, http.StatusUnauthorized, "login", loginData{CSRF: s.ensureCSRF(w, r), Error: "invalid credentials"})
		return
	}
	s.limiter.reset(clientIP(r))
	s.setSession(w, resp.Token)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if token := sessionToken(r); token != "" {
		_, _ = s.client.Do(r.Context(), ipc.AdminRequest{Action: "logout", Token: token})
	}
	s.clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	token := sessionToken(r)
	if token == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.renderDashboard(w, r, token, http.StatusOK, flashMessage(r.URL.Query().Get("msg")), "")
}

func (s *Server) upsertAccount(w http.ResponseWriter, r *http.Request) {
	token, ok := s.authorized(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	daily, err := optionalMinutes(r.PostFormValue("daily_minutes"))
	if err != nil {
		s.renderDashboard(w, r, token, http.StatusBadRequest, "", "daily minutes must be a non-negative integer")
		return
	}
	weekly, err := optionalMinutes(r.PostFormValue("weekly_minutes"))
	if err != nil {
		s.renderDashboard(w, r, token, http.StatusBadRequest, "", "weekly minutes must be a non-negative integer")
		return
	}
	resp, err := s.client.Do(r.Context(), ipc.AdminRequest{
		Action: "upsert_account",
		Token:  token,
		Account: &ipc.AccountInput{
			Username:      strings.TrimSpace(r.PostFormValue("username")),
			Enabled:       r.PostFormValue("enabled") == "on",
			DailyMinutes:  daily,
			WeeklyMinutes: weekly,
		},
	})
	if err != nil {
		s.renderDashboard(w, r, token, http.StatusBadGateway, "", "daemon unavailable")
		return
	}
	if !resp.OK {
		s.renderDashboard(w, r, token, http.StatusBadRequest, "", resp.Error)
		return
	}
	http.Redirect(w, r, "/?msg=account", http.StatusSeeOther)
}

func (s *Server) setWindows(w http.ResponseWriter, r *http.Request) {
	token, ok := s.authorized(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	accountID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || accountID <= 0 {
		http.Error(w, "bad account id", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	windows := make([]ipc.WindowInput, 0, 7)
	for weekday := 0; weekday < 7; weekday++ {
		startRaw := strings.TrimSpace(r.PostFormValue(fmt.Sprintf("start_%d", weekday)))
		endRaw := strings.TrimSpace(r.PostFormValue(fmt.Sprintf("end_%d", weekday)))
		if startRaw == "" && endRaw == "" {
			continue
		}
		if startRaw == "" || endRaw == "" {
			s.renderDashboard(w, r, token, http.StatusBadRequest, "", "each day needs both a start and an end, or leave both empty")
			return
		}
		start, err := parseClock(startRaw)
		if err != nil || start > 1439 {
			s.renderDashboard(w, r, token, http.StatusBadRequest, "", "start times must be between 00:00 and 23:59")
			return
		}
		end, err := parseClock(endRaw)
		if err != nil || end < 1 || end > 1440 {
			s.renderDashboard(w, r, token, http.StatusBadRequest, "", "end times must be between 00:01 and 24:00")
			return
		}
		if start == end {
			s.renderDashboard(w, r, token, http.StatusBadRequest, "", "start and end must differ")
			return
		}
		windows = append(windows, ipc.WindowInput{Weekday: weekday, StartMinute: start, EndMinute: end, Enabled: true})
	}
	resp, err := s.client.Do(r.Context(), ipc.AdminRequest{Action: "set_windows", Token: token, AccountID: accountID, Windows: windows})
	if err != nil {
		s.renderDashboard(w, r, token, http.StatusBadGateway, "", "daemon unavailable")
		return
	}
	if !resp.OK {
		s.renderDashboard(w, r, token, http.StatusBadRequest, "", resp.Error)
		return
	}
	http.Redirect(w, r, "/?msg=schedule", http.StatusSeeOther)
}

func (s *Server) terminate(w http.ResponseWriter, r *http.Request) {
	token, ok := s.authorized(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	accountID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || accountID <= 0 {
		http.Error(w, "bad account id", http.StatusBadRequest)
		return
	}
	resp, err := s.client.Do(r.Context(), ipc.AdminRequest{Action: "terminate", Token: token, AccountID: accountID})
	if err != nil {
		s.renderDashboard(w, r, token, http.StatusBadGateway, "", "daemon unavailable")
		return
	}
	if !resp.OK {
		s.renderDashboard(w, r, token, http.StatusBadRequest, "", resp.Error)
		return
	}
	http.Redirect(w, r, "/?msg=terminated", http.StatusSeeOther)
}

// authorized returns the session token or redirects to /login.
func (s *Server) authorized(w http.ResponseWriter, r *http.Request) (string, bool) {
	token := sessionToken(r)
	if token == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return "", false
	}
	return token, true
}

func (s *Server) renderDashboard(w http.ResponseWriter, r *http.Request, token string, status int, message, errMsg string) {
	resp, err := s.client.Do(r.Context(), ipc.AdminRequest{Action: "list", Token: token})
	if err != nil {
		slog.Error("admin list failed", "err", err)
		http.Error(w, "daemon unavailable", http.StatusBadGateway)
		return
	}
	if !resp.OK {
		s.clearSession(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data := dashboardData{
		CSRF:    s.ensureCSRF(w, r),
		Error:   errMsg,
		Message: message,
		Status:  resp.Status,
	}
	now := time.Now()
	for _, acct := range resp.Accounts {
		page := accountPage{
			View:          acct,
			TodayText:     formatDuration(time.Duration(acct.TodaySeconds) * time.Second),
			WeekText:      formatDuration(time.Duration(acct.WeekSeconds) * time.Second),
			RemainingText: "unlimited",
		}
		if acct.HasLimit {
			page.RemainingText = formatDuration(time.Duration(acct.RemainingSeconds) * time.Second)
		}
		if acct.DailyMinutes != nil {
			page.DailyValue = strconv.Itoa(*acct.DailyMinutes)
		}
		if acct.WeeklyMinutes != nil {
			page.WeeklyValue = strconv.Itoa(*acct.WeeklyMinutes)
		}
		page.Days = buildDays(acct.Windows)
		for _, u := range acct.RecentUsage {
			label := u.Day
			if t, err := time.ParseInLocation("2006-01-02", u.Day, now.Location()); err == nil {
				label = t.Format("Mon 02")
			}
			page.Recent = append(page.Recent, usageRow{Label: label, Used: formatDuration(time.Duration(u.Seconds) * time.Second)})
		}
		data.Accounts = append(data.Accounts, page)
	}
	s.render(w, status, "dashboard", data)
}

func buildDays(windows []ipc.WindowInput) []dayRow {
	order := []int{1, 2, 3, 4, 5, 6, 0} // Monday first
	out := make([]dayRow, 0, 7)
	for _, wd := range order {
		row := dayRow{Weekday: wd, Label: time.Weekday(wd).String()}
		for _, win := range windows {
			if win.Weekday == wd && win.Enabled {
				row.Start = formatClock(win.StartMinute)
				row.End = formatClock(win.EndMinute)
				break
			}
		}
		out = append(out, row)
	}
	return out
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := s.tmpl.execute(&buf, name, data); err != nil {
		slog.Error("render template", "template", name, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) ensureCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("pc_csrf"); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	token := randomToken()
	http.SetCookie(w, &http.Cookie{
		Name:     "pc_csrf",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   12 * 60 * 60,
	})
	return token
}

func (s *Server) checkCSRF(r *http.Request) bool {
	c, err := r.Cookie("pc_csrf")
	if err != nil || len(c.Value) < 32 {
		return false
	}
	form := r.PostFormValue("csrf")
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(form)) == 1
}

func (s *Server) setSession(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "pc_admin",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   12 * 60 * 60,
	})
}

func (s *Server) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "pc_admin",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func sessionToken(r *http.Request) string {
	c, err := r.Cookie("pc_admin")
	if err != nil {
		return ""
	}
	return c.Value
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func randomToken() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func parseClock(s string) (int, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, errors.New("expected HH:MM")
	}
	hour, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, err
	}
	minute, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, err
	}
	if hour < 0 || hour > 24 || minute < 0 || minute > 59 {
		return 0, errors.New("time out of range")
	}
	if hour == 24 && minute != 0 {
		return 0, errors.New("24:00 is the only valid hour-24 time")
	}
	return hour*60 + minute, nil
}

func formatClock(minutes int) string {
	return fmt.Sprintf("%02d:%02d", minutes/60, minutes%60)
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Minute)
	hours := d / time.Hour
	mins := (d % time.Hour) / time.Minute
	if hours > 0 {
		return fmt.Sprintf("%dh %02dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func optionalMinutes(raw string) (*int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return nil, err
	}
	if v < 0 || v > 10080 {
		return nil, errors.New("minutes out of range")
	}
	return &v, nil
}

func flashMessage(code string) string {
	switch code {
	case "account":
		return "Account saved."
	case "schedule":
		return "Schedule saved."
	case "terminated":
		return "Sessions terminated."
	default:
		return ""
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	max      int
	window   time.Duration
	now      func() time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{attempts: map[string][]time.Time{}, max: max, window: window, now: time.Now}
}

func (l *loginLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	kept := l.attempts[key][:0]
	for _, t := range l.attempts[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.max {
		l.attempts[key] = kept
		return false
	}
	l.attempts[key] = append(kept, now)
	return true
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}
