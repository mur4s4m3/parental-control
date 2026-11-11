package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mur4s4m3/parental-control/internal/policy"
	"github.com/mur4s4m3/parental-control/internal/store"
)

// Explain describes what pcd answers for a PAM login check of username. It is
// used by `pcd -check-account` so an unexplained "login still works" can be
// diagnosed without reading the database by hand.
type Explain struct {
	Username string
	// Managed is false when no account row matches, which makes PAM allow the
	// login regardless of any schedule.
	Managed  bool
	Account  store.Account
	Windows  []store.Window
	Today    string
	TodayUse time.Duration
	WeekUse  time.Duration
	Decision policy.Decision
	// Managed lists the account names that are in the database, to show
	// near-misses when Username is not found.
	ManagedNames []string
}

// ExplainAccount reports the stored rules and the decision Evaluate would make
// right now.
func (s *Service) ExplainAccount(ctx context.Context, username string) (Explain, error) {
	username = strings.TrimSpace(username)
	out := Explain{Username: username, Today: time.Now().Format("2006-01-02")}

	acct, ok, err := s.store.GetAccount(ctx, username)
	if err != nil {
		return out, err
	}
	if !ok {
		accounts, err := s.store.ListAccounts(ctx)
		if err != nil {
			return out, err
		}
		for _, a := range accounts {
			out.ManagedNames = append(out.ManagedNames, a.Username)
		}
		return out, nil
	}

	out.Managed = true
	out.Account = acct
	windows, err := s.store.WindowsFor(ctx, acct.ID)
	if err != nil {
		return out, err
	}
	out.Windows = windows

	now := time.Now()
	weekStart := startOfWeek(now)
	usage, err := s.store.UsageSince(ctx, acct.ID, weekStart.Format("2006-01-02"))
	if err != nil {
		return out, err
	}
	var weekSeconds int64
	for _, u := range usage {
		weekSeconds += u.Seconds
		if u.Day == out.Today {
			out.TodayUse = time.Duration(u.Seconds) * time.Second
		}
	}
	out.WeekUse = time.Duration(weekSeconds) * time.Second

	decision, err := s.evaluate(ctx, acct, now)
	if err != nil {
		return out, err
	}
	out.Decision = decision
	return out, nil
}

// Text renders an Explain for humans.
func (e Explain) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "account:       %s\n", e.Username)
	if !e.Managed {
		b.WriteString("managed:       NO\n")
		b.WriteString("  This account is not in the database, so the PAM check allows it at\n")
		b.WriteString("  any time. Usernames are case-sensitive and must match the OS account.\n")
		if len(e.ManagedNames) == 0 {
			b.WriteString("  Managed accounts: (none)\n")
		} else {
			fmt.Fprintf(&b, "  Managed accounts: %s\n", strings.Join(e.ManagedNames, ", "))
		}
		return b.String()
	}

	state := "enabled"
	if !e.Account.Enabled {
		state = "DISABLED"
	}
	fmt.Fprintf(&b, "managed:       yes (id %d, %s)\n", e.Account.ID, state)
	fmt.Fprintf(&b, "daily budget:  %s\n", minutesText(e.Account.DailyMinutes))
	fmt.Fprintf(&b, "weekly budget: %s\n", minutesText(e.Account.WeeklyMinutes))
	fmt.Fprintf(&b, "today:         %s, used %s\n", e.Today, shortDuration(e.TodayUse))
	fmt.Fprintf(&b, "this week:     used %s\n", shortDuration(e.WeekUse))

	if len(e.Windows) == 0 {
		b.WriteString("allowed hours: none configured, so there is no time-of-day limit\n")
	} else {
		b.WriteString("allowed hours:\n")
		for _, w := range e.Windows {
			label := time.Weekday(w.Weekday).String()
			if !w.Enabled {
				label += " (disabled)"
			}
			fmt.Fprintf(&b, "  %-10s %02d:%02d-%02d:%02d\n",
				label, w.StartMinute/60, w.StartMinute%60, w.EndMinute/60, w.EndMinute%60)
		}
	}

	verdict := "ALLOW"
	if !e.Decision.Allowed {
		verdict = "DENY"
	}
	fmt.Fprintf(&b, "pam decision:  %s (%s)\n", verdict, e.Decision.Reason)
	return b.String()
}

func minutesText(value *int) string {
	if value == nil {
		return "unlimited"
	}
	return fmt.Sprintf("%d minutes", *value)
}

// shortDuration renders a duration as HhMmSs, good enough for diagnostics.
func shortDuration(d time.Duration) string {
	d = d.Round(time.Second)
	hours := int(d / time.Hour)
	minutes := int((d % time.Hour) / time.Minute)
	seconds := int((d % time.Minute) / time.Second)
	if hours > 0 {
		return fmt.Sprintf("%dh%02dm", hours, minutes)
	}
	if minutes > 0 {
		return fmt.Sprintf("%dm%02ds", minutes, seconds)
	}
	return fmt.Sprintf("%ds", seconds)
}
