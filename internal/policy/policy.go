// Package policy contains the pure scheduling and budget decision engine.
package policy

import (
	"time"
)

// Window is a recurring local-time window. StartMinute < EndMinute stays on the
// same weekday; StartMinute > EndMinute crosses midnight into the next day.
// Weekday uses time.Weekday (0 = Sunday).
type Window struct {
	Weekday     int
	StartMinute int
	EndMinute   int
	Enabled     bool
}

type Rules struct {
	Enabled bool
	Windows []Window
	// nil means unlimited; a non-nil zero duration means "no time left".
	DailyLimit  *time.Duration
	WeeklyLimit *time.Duration
	TodayUsed   time.Duration
	WeekUsed    time.Duration
}

type Decision struct {
	Allowed   bool
	HasLimit  bool
	Remaining time.Duration
	Reason    string
}

const reasonOK = "within allowed schedule"

// Evaluate decides whether a login may proceed at now. Callers must pass a
// local-time value; usage buckets are maintained in the same location.
func Evaluate(now time.Time, r Rules) Decision {
	if !r.Enabled {
		return Decision{Allowed: false, Reason: "account is disabled"}
	}

	if len(enabledWindows(r.Windows)) > 0 && !insideAnyWindow(r.Windows, now) {
		return Decision{Allowed: false, Reason: "outside allowed hours"}
	}

	remaining := time.Duration(0)
	hasLimit := false
	if r.DailyLimit != nil {
		hasLimit = true
		remaining = *r.DailyLimit - r.TodayUsed
	}
	if r.WeeklyLimit != nil {
		weekRemaining := *r.WeeklyLimit - r.WeekUsed
		if !hasLimit || weekRemaining < remaining {
			remaining = weekRemaining
		}
		hasLimit = true
	}

	if hasLimit {
		if remaining <= 0 {
			return Decision{HasLimit: true, Remaining: 0, Reason: "time budget exhausted"}
		}
		return Decision{Allowed: true, HasLimit: true, Remaining: remaining, Reason: reasonOK}
	}
	return Decision{Allowed: true, Reason: reasonOK}
}

func enabledWindows(windows []Window) []Window {
	out := make([]Window, 0, len(windows))
	for _, w := range windows {
		if w.Enabled && w.StartMinute != w.EndMinute {
			out = append(out, w)
		}
	}
	return out
}

func insideAnyWindow(windows []Window, now time.Time) bool {
	for _, w := range windows {
		if windowActive(w, now) {
			return true
		}
	}
	return false
}

func windowActive(w Window, now time.Time) bool {
	if !w.Enabled || w.StartMinute == w.EndMinute {
		return false
	}
	minute := now.Hour()*60 + now.Minute()
	weekday := int(now.Weekday())

	if w.StartMinute < w.EndMinute {
		return weekday == w.Weekday && minute >= w.StartMinute && minute < w.EndMinute
	}

	// Overnight window: the opening day owns the window.
	if weekday == w.Weekday && minute >= w.StartMinute {
		return true
	}
	next := (w.Weekday + 1) % 7
	return weekday == next && minute < w.EndMinute
}
