package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func intp(v int) *int { return &v }

func TestAccountAndWindows(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	a, err := st.UpsertAccount(ctx, "alice", true, intp(90), nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Username != "alice" || !a.Enabled || a.DailyMinutes == nil || *a.DailyMinutes != 90 {
		t.Fatalf("unexpected account: %+v", a)
	}

	// Upsert must update, not duplicate.
	a2, err := st.UpsertAccount(ctx, "alice", false, nil, intp(600))
	if err != nil {
		t.Fatal(err)
	}
	if a2.ID != a.ID || a2.Enabled || a2.DailyMinutes != nil || a2.WeeklyMinutes == nil || *a2.WeeklyMinutes != 600 {
		t.Fatalf("upsert did not update: %+v", a2)
	}
	accounts, err := st.ListAccounts(ctx)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("accounts=%v err=%v", accounts, err)
	}

	windows := []Window{
		{Weekday: 1, StartMinute: 22 * 60, EndMinute: 6 * 60, Enabled: true},
		{Weekday: 6, StartMinute: 8 * 60, EndMinute: 20 * 60, Enabled: true},
	}
	if err := st.ReplaceWindows(ctx, a.ID, windows); err != nil {
		t.Fatal(err)
	}
	got, err := st.WindowsFor(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Weekday != 1 || got[1].EndMinute != 20*60 {
		t.Fatalf("unexpected windows: %+v", got)
	}
}

func TestUsageAccumulatesPerDay(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a, err := st.UpsertAccount(ctx, "kid", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUsage(ctx, a.ID, "2026-11-07", 30); err != nil {
		t.Fatal(err)
	}
	if err := st.AddUsage(ctx, a.ID, "2026-11-07", 45); err != nil {
		t.Fatal(err)
	}
	if err := st.AddUsage(ctx, a.ID, "2026-11-08", 10); err != nil {
		t.Fatal(err)
	}
	secs, err := st.UsageForDay(ctx, a.ID, "2026-11-07")
	if err != nil || secs != 75 {
		t.Fatalf("seconds=%d err=%v", secs, err)
	}
	usage, err := st.UsageSince(ctx, a.ID, "2026-11-07")
	if err != nil || len(usage) != 2 {
		t.Fatalf("usage=%+v err=%v", usage, err)
	}
}

func TestReconcileSessions(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a, err := st.UpsertAccount(ctx, "kid", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now().Add(-time.Hour)
	if err := st.ReconcileSessions(ctx, []Session{
		{ID: "s1", AccountID: a.ID, Service: "gdm", StartedAt: start},
		{ID: "s2", AccountID: a.ID, Service: "sshd", StartedAt: start},
	}); err != nil {
		t.Fatal(err)
	}
	counts, err := st.ActiveSessionCounts(ctx)
	if err != nil || counts[a.ID] != 2 {
		t.Fatalf("counts=%v err=%v", counts, err)
	}

	if err := st.ReconcileSessions(ctx, []Session{{ID: "s2", AccountID: a.ID}}); err != nil {
		t.Fatal(err)
	}
	counts, err = st.ActiveSessionCounts(ctx)
	if err != nil || counts[a.ID] != 1 {
		t.Fatalf("counts after reconcile=%v err=%v", counts, err)
	}
}
