package service

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mur4s4m3/parental-control/internal/config"
	"github.com/mur4s4m3/parental-control/internal/ipc"
	"github.com/mur4s4m3/parental-control/internal/logind"
	"github.com/mur4s4m3/parental-control/internal/store"
)

func newTestService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Admin.Username = "admin"
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admin.PasswordHash = string(hash)
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	lm, err := logind.New(false)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(cfg, st, lm, "test")
	svc.notifier = discardNotifier{}
	return svc, st
}

func TestCheckPAMUnmanagedAccountAllowed(t *testing.T) {
	svc, _ := newTestService(t)
	d, err := svc.CheckPAM(context.Background(), "nobody-special")
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed {
		t.Fatalf("unmanaged account must be allowed, got %+v", d)
	}
}

func TestCheckPAMUsesBudgetAndWindows(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	acct, err := st.UpsertAccount(ctx, "kid", true, intp(60), nil)
	if err != nil {
		t.Fatal(err)
	}

	d, err := svc.CheckPAM(ctx, "kid")
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || d.RemainingSeconds < 3500 {
		t.Fatalf("expected ~60m remaining, got %+v", d)
	}

	today := time.Now().Format("2006-01-02")
	if err := st.AddUsage(ctx, acct.ID, today, 60*60); err != nil {
		t.Fatal(err)
	}
	d, err = svc.CheckPAM(ctx, "kid")
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed {
		t.Fatalf("exhausted budget must deny, got %+v", d)
	}

	// Setting the account to 0 minutes must deny, not mean unlimited.
	if _, err := st.UpsertAccount(ctx, "kid", true, intp(0), nil); err != nil {
		t.Fatal(err)
	}
	d, err = svc.CheckPAM(ctx, "kid")
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed {
		t.Fatalf("zero budget must deny, got %+v", d)
	}
}

func TestAdminFlow(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)

	if resp := svc.Admin(ctx, ipc.AdminRequest{Action: "login", Username: "admin", Password: "wrong"}); resp.OK {
		t.Fatal("wrong password must fail")
	}
	login := svc.Admin(ctx, ipc.AdminRequest{Action: "login", Username: "admin", Password: "secret"})
	if !login.OK || login.Token == "" {
		t.Fatalf("login failed: %+v", login)
	}
	token := login.Token

	if resp := svc.Admin(ctx, ipc.AdminRequest{Action: "list"}); resp.OK {
		t.Fatal("list without token must fail")
	}

	upsert := svc.Admin(ctx, ipc.AdminRequest{
		Action: "upsert_account",
		Token:  token,
		Account: &ipc.AccountInput{
			Username:     "kid",
			Enabled:      true,
			DailyMinutes: intp(30),
		},
	})
	if !upsert.OK {
		t.Fatalf("upsert failed: %+v", upsert)
	}
	if resp := svc.Admin(ctx, ipc.AdminRequest{
		Action:  "upsert_account",
		Token:   token,
		Account: &ipc.AccountInput{Username: "root", Enabled: true},
	}); resp.OK {
		t.Fatal("root must not be manageable")
	}

	acct, ok, err := st.GetAccount(ctx, "kid")
	if err != nil || !ok {
		t.Fatalf("account missing: %v %v", ok, err)
	}

	windows := svc.Admin(ctx, ipc.AdminRequest{
		Action:    "set_windows",
		Token:     token,
		AccountID: acct.ID,
		Windows: []ipc.WindowInput{
			{Weekday: 1, StartMinute: 22 * 60, EndMinute: 6 * 60, Enabled: true},
		},
	})
	if !windows.OK {
		t.Fatalf("set_windows failed: %+v", windows)
	}

	list := svc.Admin(ctx, ipc.AdminRequest{Action: "list", Token: token})
	if !list.OK || len(list.Accounts) != 1 {
		t.Fatalf("list failed: %+v", list)
	}
	if list.Accounts[0].Username != "kid" || len(list.Accounts[0].Windows) != 1 {
		t.Fatalf("unexpected account view: %+v", list.Accounts[0])
	}
	if list.Status == nil || list.Status.ManagedAccounts != 1 || list.Status.Version != "test" {
		t.Fatalf("unexpected status: %+v", list.Status)
	}

	if resp := svc.Admin(ctx, ipc.AdminRequest{Action: "terminate", Token: token, AccountID: acct.ID}); !resp.OK {
		t.Fatalf("terminate failed: %+v", resp)
	}

	if resp := svc.Admin(ctx, ipc.AdminRequest{Action: "logout", Token: token}); !resp.OK {
		t.Fatalf("logout failed: %+v", resp)
	}
	if resp := svc.Admin(ctx, ipc.AdminRequest{Action: "list", Token: token}); resp.OK {
		t.Fatal("token must be invalid after logout")
	}
}

func TestAdminRejectsInvalidWindows(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	login := svc.Admin(ctx, ipc.AdminRequest{Action: "login", Username: "admin", Password: "secret"})
	acct, err := st.UpsertAccount(ctx, "kid", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := [][]ipc.WindowInput{
		{{Weekday: 7, StartMinute: 0, EndMinute: 10}},
		{{Weekday: 1, StartMinute: 10, EndMinute: 10}},
		{{Weekday: 1, StartMinute: -1, EndMinute: 10}},
		{{Weekday: 1, StartMinute: 0, EndMinute: 0}},
	}
	for _, windows := range cases {
		if resp := svc.Admin(ctx, ipc.AdminRequest{Action: "set_windows", Token: login.Token, AccountID: acct.ID, Windows: windows}); resp.OK {
			t.Fatalf("expected rejection for %+v", windows)
		}
	}
}

func intp(v int) *int { return &v }
