// Package logind abstracts the systemd-logind D-Bus API used for accounting
// and enforcement. The real implementation is Linux-only.
package logind

import (
	"context"
	"errors"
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
func New(enabled bool) (Manager, error) {
	if !enabled {
		return noop{}, nil
	}
	return newPlatformManager()
}

var errUnsupported = errors.New("logind: unsupported platform")
