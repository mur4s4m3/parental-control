// Package store persists accounts, schedules, usage and session history in SQLite.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaFS embed.FS

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: empty database path")
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("store: create state directory: %w", err)
		}
	}

	// modernc.org/sqlite is a pure-Go driver; keep CGO disabled for the Go binaries.
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	// One connection keeps writes serialized and avoids SQLITE_BUSY surprises.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: ping %s: %w", path, err)
	}

	s := &Store{db: db}
	if err := s.Migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Migrate(ctx context.Context) error {
	raw, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		return fmt.Errorf("store: read schema: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range strings.Split(string(raw), ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
	}
	return tx.Commit()
}

type Account struct {
	ID            int64
	Username      string
	Enabled       bool
	DailyMinutes  *int
	WeeklyMinutes *int
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type Window struct {
	ID          int64
	AccountID   int64
	Weekday     int
	StartMinute int
	EndMinute   int
	Enabled     bool
}

type Usage struct {
	Day     string
	Seconds int64
}

type Session struct {
	ID         string
	AccountID  int64
	Service    string
	StartedAt  time.Time
	LastSeenAt time.Time
	Active     bool
}

const accountColumns = `id, username, enabled, daily_minutes, weekly_minutes, created_at, updated_at`

func scanAccount(row interface{ Scan(dest ...any) error }) (Account, error) {
	var (
		a       Account
		enabled int
		daily   sql.NullInt64
		weekly  sql.NullInt64
		created string
		updated string
	)
	if err := row.Scan(&a.ID, &a.Username, &enabled, &daily, &weekly, &created, &updated); err != nil {
		return Account{}, err
	}
	a.Enabled = enabled != 0
	if daily.Valid {
		v := int(daily.Int64)
		a.DailyMinutes = &v
	}
	if weekly.Valid {
		v := int(weekly.Int64)
		a.WeeklyMinutes = &v
	}
	a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	a.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return a, nil
}

func (s *Store) GetAccount(ctx context.Context, username string) (Account, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+accountColumns+` FROM accounts WHERE username = ?`, username)
	a, err := scanAccount(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, false, nil
	}
	if err != nil {
		return Account{}, false, err
	}
	return a, true, nil
}

func (s *Store) GetAccountByID(ctx context.Context, id int64) (Account, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+accountColumns+` FROM accounts WHERE id = ?`, id)
	a, err := scanAccount(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, false, nil
	}
	if err != nil {
		return Account{}, false, err
	}
	return a, true, nil
}

func (s *Store) ListAccounts(ctx context.Context) ([]Account, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+accountColumns+` FROM accounts ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) UpsertAccount(ctx context.Context, username string, enabled bool, daily, weekly *int) (Account, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO accounts (username, enabled, daily_minutes, weekly_minutes, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(username) DO UPDATE SET
			enabled = excluded.enabled,
			daily_minutes = excluded.daily_minutes,
			weekly_minutes = excluded.weekly_minutes,
			updated_at = excluded.updated_at`,
		username, boolInt(enabled), nullableInt(daily), nullableInt(weekly), now, now)
	if err != nil {
		return Account{}, err
	}
	a, ok, err := s.GetAccount(ctx, username)
	if err != nil {
		return Account{}, err
	}
	if !ok {
		return Account{}, errors.New("store: account disappeared after upsert")
	}
	return a, nil
}

func (s *Store) DeleteAccount(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, id)
	return err
}

func (s *Store) WindowsFor(ctx context.Context, accountID int64) ([]Window, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, account_id, weekday, start_minute, end_minute, enabled
		FROM windows WHERE account_id = ? ORDER BY weekday, start_minute`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Window
	for rows.Next() {
		var w Window
		var enabled int
		if err := rows.Scan(&w.ID, &w.AccountID, &w.Weekday, &w.StartMinute, &w.EndMinute, &enabled); err != nil {
			return nil, err
		}
		w.Enabled = enabled != 0
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) ReplaceWindows(ctx context.Context, accountID int64, windows []Window) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM windows WHERE account_id = ?`, accountID); err != nil {
		return err
	}
	for _, w := range windows {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO windows (account_id, weekday, start_minute, end_minute, enabled)
			VALUES (?, ?, ?, ?, ?)`,
			accountID, w.Weekday, w.StartMinute, w.EndMinute, boolInt(w.Enabled)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) AddUsage(ctx context.Context, accountID int64, day string, seconds int64) error {
	if seconds <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO usage (account_id, day, seconds) VALUES (?, ?, ?)
		ON CONFLICT(account_id, day) DO UPDATE SET seconds = usage.seconds + excluded.seconds`,
		accountID, day, seconds)
	return err
}

func (s *Store) UsageForDay(ctx context.Context, accountID int64, day string) (int64, error) {
	var seconds int64
	err := s.db.QueryRowContext(ctx, `SELECT seconds FROM usage WHERE account_id = ? AND day = ?`, accountID, day).Scan(&seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seconds, err
}

func (s *Store) UsageSince(ctx context.Context, accountID int64, fromDay string) ([]Usage, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT day, seconds FROM usage WHERE account_id = ? AND day >= ? ORDER BY day`, accountID, fromDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Usage
	for rows.Next() {
		var u Usage
		if err := rows.Scan(&u.Day, &u.Seconds); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ReconcileSessions marks every known session inactive, then upserts the sessions
// reported by logind as active.
func (s *Store) ReconcileSessions(ctx context.Context, sessions []Session) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET active = 0 WHERE active = 1`); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, sess := range sessions {
		started := sess.StartedAt
		if started.IsZero() {
			started = time.Now()
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO sessions (id, account_id, service, started_at, last_seen_at, active)
			VALUES (?, ?, ?, ?, ?, 1)
			ON CONFLICT(id) DO UPDATE SET
				last_seen_at = excluded.last_seen_at,
				active = 1,
				service = excluded.service`,
			sess.ID, sess.AccountID, sess.Service, started.UTC().Format(time.RFC3339Nano), now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ActiveSessionCounts(ctx context.Context) (map[int64]int, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT account_id, COUNT(*) FROM sessions WHERE active = 1 GROUP BY account_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

func (s *Store) Audit(ctx context.Context, accountID *int64, kind, detail string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO events (account_id, at, kind, detail) VALUES (?, ?, ?, ?)`,
		accountID, time.Now().UTC().Format(time.RFC3339Nano), kind, detail)
	return err
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func nullableInt(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}
