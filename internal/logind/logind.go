// Package logind abstracts the systemd-logind D-Bus API used for accounting
// and enforcement. The real implementation is Linux-only.
package logind

import (
	"context"
	"errors"
	"log/slog"
	"sync"
)

type Session struct {
	ID       string
	Username string
	UID      uint32
	Seat     string
	Service  string
}

type Manager interface {
	ListSessions(ctx context.Context) ([]Session, error)
	TerminateSession(ctx context.Context, id string) error
	LockSession(ctx context.Context, id string) error
}

type noop struct{}

func (noop) ListSessions(context.Context) ([]Session, error) { return nil, nil }
func (noop) TerminateSession(context.Context, string) error  { return nil }
func (noop) LockSession(context.Context, string) error       { return nil }
func (noop) String() string                                  { return "noop" }

// New returns a Manager. On non-Linux platforms (or when disabled) it returns a
// no-op manager; callers must not expect enforcement in that case.
//
// On Linux the returned manager connects lazily: it touches the system bus on
// the first sweep, never during startup. The daemon starts before logind (and
// before the bus) on some boots, and with a fail-closed PAM module an early
// exit would leave the machine unable to answer a single login.
func New(enabled bool) (Manager, error) {
	if !enabled {
		return noop{}, nil
	}
	return newPlatformManager()
}

var errUnsupported = errors.New("logind: unsupported platform")

// connectFunc opens a backend. Tests substitute it.
type connectFunc func() (Manager, error)

// lazyManager opens the backend on first use and retries after every failure.
// A single Manager is cached until a call fails, so a restarted system bus or
// logind is picked up without restarting the daemon.
type lazyManager struct {
	mu      sync.Mutex
	connect connectFunc
	inner   Manager
	failing bool
}

// newLazy wraps connect so callers never have to deal with a missing bus at
// startup. A failed connect is reported as a normal call error and retried.
func newLazy(connect connectFunc) Manager {
	return &lazyManager{connect: connect}
}

func (m *lazyManager) backend() (Manager, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inner != nil {
		return m.inner, nil
	}
	mgr, err := m.connect()
	if err != nil {
		// Log the transition only: the sweep runs every tick and would
		// otherwise fill the journal while logind is unavailable.
		if !m.failing {
			m.failing = true
			slog.Warn("logind is not reachable; session accounting is paused (PAM login checks keep working)",
				"err", err,
				"fix", "systemctl status systemd-logind dbus")
		}
		return nil, err
	}
	if m.failing {
		m.failing = false
		slog.Info("logind is reachable again; session accounting resumed")
	}
	m.inner = mgr
	return mgr, nil
}

// discard drops a backend after a failed call so the next call reconnects.
func (m *lazyManager) discard(mgr Manager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inner == mgr {
		m.inner = nil
	}
}

func (m *lazyManager) ListSessions(ctx context.Context) ([]Session, error) {
	mgr, err := m.backend()
	if err != nil {
		return nil, err
	}
	sessions, err := mgr.ListSessions(ctx)
	if err != nil {
		m.discard(mgr)
		return nil, err
	}
	return sessions, nil
}

func (m *lazyManager) TerminateSession(ctx context.Context, id string) error {
	mgr, err := m.backend()
	if err != nil {
		return err
	}
	if err := mgr.TerminateSession(ctx, id); err != nil {
		m.discard(mgr)
		return err
	}
	return nil
}

func (m *lazyManager) LockSession(ctx context.Context, id string) error {
	mgr, err := m.backend()
	if err != nil {
		return err
	}
	if err := mgr.LockSession(ctx, id); err != nil {
		m.discard(mgr)
		return err
	}
	return nil
}
