package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mur4s4m3/parental-control/internal/store"
)

func TestExplainUnmanagedAccount(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newLoggingService(t, &fakeLogind{}, nil)
	if _, err := st.UpsertAccount(ctx, "kid", true, nil, nil); err != nil {
		t.Fatal(err)
	}

	explain, err := svc.ExplainAccount(ctx, "someone-else")
	if err != nil {
		t.Fatal(err)
	}
	if explain.Managed {
		t.Fatal("account must be reported as unmanaged")
	}
	if len(explain.ManagedNames) != 1 || explain.ManagedNames[0] != "kid" {
		t.Fatalf("managed names = %v, want [kid]", explain.ManagedNames)
	}
	text := explain.Text()
	for _, want := range []string{"managed:       NO", "not in the database", "Managed accounts: kid"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
}

func TestExplainDeniedOutsideWindow(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	minute := now.Hour()*60 + now.Minute()
	start, end := minute+2, minute+4
	if end > 1440 {
		start, end = minute-4, minute-2
	}
	svc, st, _ := newLoggingService(t, &fakeLogind{}, nil)
	acct, err := st.UpsertAccount(ctx, "kid", true, intp(60), nil)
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

	explain, err := svc.ExplainAccount(ctx, "kid")
	if err != nil {
		t.Fatal(err)
	}
	if !explain.Managed {
		t.Fatal("account must be reported as managed")
	}
	if explain.Decision.Allowed {
		t.Fatalf("decision must deny outside the window: %+v", explain.Decision)
	}
	if explain.Decision.Reason != "outside allowed hours" {
		t.Fatalf("reason = %q", explain.Decision.Reason)
	}
	text := explain.Text()
	for _, want := range []string{"pam decision:  DENY (outside allowed hours)", "daily budget:  60 minutes", "allowed hours:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
}

func TestExplainUnrestrictedAccount(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newLoggingService(t, &fakeLogind{}, nil)
	if _, err := st.UpsertAccount(ctx, "kid", true, nil, nil); err != nil {
		t.Fatal(err)
	}
	explain, err := svc.ExplainAccount(ctx, "kid")
	if err != nil {
		t.Fatal(err)
	}
	if !explain.Decision.Allowed {
		t.Fatalf("account without windows or budgets must be allowed: %+v", explain.Decision)
	}
	text := explain.Text()
	for _, want := range []string{
		"daily budget:  unlimited",
		"weekly budget: unlimited",
		"no time-of-day limit",
		"pam decision:  ALLOW (within allowed schedule)",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
}

func TestShortDuration(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{0, "0s"},
		{45 * time.Second, "45s"},
		{90 * time.Second, "1m30s"},
		{2*time.Hour + 5*time.Minute + 9*time.Second, "2h05m"},
	}
	for _, tc := range cases {
		if got := shortDuration(tc.in); got != tc.want {
			t.Fatalf("shortDuration(%s) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
