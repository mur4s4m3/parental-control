package logind

import (
	"context"
	"errors"
	"sync"
	"testing"
)

type fakeManager struct {
	mu        sync.Mutex
	sessions  []Session
	listErr   error
	terminate error
	lock      error
	calls     int
}

func (f *fakeManager) ListSessions(context.Context) ([]Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.sessions, nil
}

func (f *fakeManager) TerminateSession(context.Context, string) error { return f.terminate }
func (f *fakeManager) LockSession(context.Context, string) error      { return f.lock }

func (f *fakeManager) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestNewDisabledReturnsNoop(t *testing.T) {
	m, err := New(false)
	if err != nil {
		t.Fatalf("New(false): %v", err)
	}
	sessions, err := m.ListSessions(context.Background())
	if err != nil || len(sessions) != 0 {
		t.Fatalf("noop ListSessions = %v, %v", sessions, err)
	}
}

// A missing system bus at startup must not be fatal. The first call reports the
// error and the next one retries, which is what lets pcd start before logind.
func TestLazyManagerRetriesAfterConnectFailure(t *testing.T) {
	attempts := 0
	fake := &fakeManager{sessions: []Session{{ID: "1"}}}
	m := newLazy(func() (Manager, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("system bus not ready")
		}
		return fake, nil
	})

	if _, err := m.ListSessions(context.Background()); err == nil {
		t.Fatal("first call must report the connect failure")
	}
	sessions, err := m.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("second call after reconnect: %v", err)
	}
	if len(sessions) != 1 || sessions[0].ID != "1" {
		t.Fatalf("sessions = %v, want one with ID 1", sessions)
	}
	if attempts != 2 {
		t.Fatalf("connect attempts = %d, want 2", attempts)
	}

	// The backend is reused once connected.
	if _, err := m.ListSessions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Fatalf("connect attempts = %d after reuse, want 2", attempts)
	}
}

// A call that fails (for example because the bus restarted) must drop the
// cached backend so the next call dials again.
func TestLazyManagerReconnectsAfterCallFailure(t *testing.T) {
	first := &fakeManager{listErr: errors.New("bus connection closed")}
	second := &fakeManager{sessions: []Session{{ID: "2"}}}
	attempts := 0
	m := newLazy(func() (Manager, error) {
		attempts++
		if attempts == 1 {
			return first, nil
		}
		return second, nil
	})

	if _, err := m.ListSessions(context.Background()); err == nil {
		t.Fatal("first call must report the backend error")
	}
	sessions, err := m.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if len(sessions) != 1 || sessions[0].ID != "2" {
		t.Fatalf("sessions = %v, want one with ID 2", sessions)
	}
	if attempts != 2 {
		t.Fatalf("connect attempts = %d, want 2", attempts)
	}
	if first.callCount() != 1 {
		t.Fatalf("old backend called %d times, want 1", first.callCount())
	}
}

func TestLazyManagerTerminateUsesBackend(t *testing.T) {
	fake := &fakeManager{}
	m := newLazy(func() (Manager, error) { return fake, nil })
	if err := m.TerminateSession(context.Background(), "7"); err != nil {
		t.Fatalf("TerminateSession: %v", err)
	}
	fake.terminate = errors.New("no such session")
	if err := m.TerminateSession(context.Background(), "8"); err == nil {
		t.Fatal("backend error must be returned")
	}
	if err := m.LockSession(context.Background(), "8"); err != nil {
		t.Fatalf("LockSession after reconnect: %v", err)
	}
}
