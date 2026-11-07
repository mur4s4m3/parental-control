package policy

import (
	"testing"
	"time"
)

// at builds a local time for a specific weekday/time. 2026-11-02 is a Monday.
func at(day time.Weekday, hour, minute int) time.Time {
	base := time.Date(2026, 11, 2, 0, 0, 0, 0, time.Local) // Monday
	offset := (int(day) - int(time.Monday) + 7) % 7
	return base.AddDate(0, 0, offset).Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
}

func limit(d time.Duration) *time.Duration { return &d }

func TestScheduleWindows(t *testing.T) {
	rules := Rules{
		Enabled: true,
		Windows: []Window{
			{Weekday: int(time.Monday), StartMinute: 8 * 60, EndMinute: 20 * 60, Enabled: true},
			{Weekday: int(time.Friday), StartMinute: 22 * 60, EndMinute: 6 * 60, Enabled: true}, // overnight
		},
	}

	cases := []struct {
		name string
		now  time.Time
		want bool
	}{
		{"inside monday window", at(time.Monday, 9, 0), true},
		{"before monday window", at(time.Monday, 7, 59), false},
		{"at monday end boundary", at(time.Monday, 20, 0), false},
		{"friday late", at(time.Friday, 23, 30), true},
		{"saturday early (overnight)", at(time.Saturday, 5, 59), true},
		{"saturday after overnight", at(time.Saturday, 6, 0), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(tc.now, rules)
			if got.Allowed != tc.want {
				t.Fatalf("Allowed=%v (%s), want %v", got.Allowed, got.Reason, tc.want)
			}
		})
	}
}

func TestNoWindowsMeansNoHourRestriction(t *testing.T) {
	d := Evaluate(at(time.Wednesday, 3, 0), Rules{Enabled: true})
	if !d.Allowed {
		t.Fatalf("expected allow, got %s", d.Reason)
	}
}

func TestBudgets(t *testing.T) {
	base := at(time.Tuesday, 12, 0)

	t.Run("daily exhausted", func(t *testing.T) {
		d := Evaluate(base, Rules{Enabled: true, DailyLimit: limit(time.Hour), TodayUsed: time.Hour})
		if d.Allowed || d.Remaining != 0 {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("zero budget denies immediately", func(t *testing.T) {
		d := Evaluate(base, Rules{Enabled: true, DailyLimit: limit(0)})
		if d.Allowed || !d.HasLimit {
			t.Fatalf("zero budget must be a real limit, got %+v", d)
		}
	})
	t.Run("daily remaining", func(t *testing.T) {
		d := Evaluate(base, Rules{Enabled: true, DailyLimit: limit(time.Hour), TodayUsed: 40 * time.Minute})
		if !d.Allowed || d.Remaining != 20*time.Minute {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("weekly tighter than daily", func(t *testing.T) {
		d := Evaluate(base, Rules{
			Enabled: true, DailyLimit: limit(2 * time.Hour), WeeklyLimit: limit(3 * time.Hour),
			TodayUsed: 10 * time.Minute, WeekUsed: 2*time.Hour + 50*time.Minute,
		})
		if !d.Allowed || d.Remaining != 10*time.Minute {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("unlimited", func(t *testing.T) {
		d := Evaluate(base, Rules{Enabled: true, TodayUsed: 100 * time.Hour})
		if !d.Allowed || d.HasLimit {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		d := Evaluate(base, Rules{Enabled: false})
		if d.Allowed {
			t.Fatal("disabled account must be denied")
		}
	})
}
