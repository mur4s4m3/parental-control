// Package notify shows short messages to a logged-in desktop user. It is used
// to warn about upcoming session enforcement before the grace period expires.
package notify

import (
	"context"
	"time"
)

// Notifier delivers a message to the desktop session of uid. Implementations
// must be safe to call from a goroutine; they should give up when timeout
// elapses and never block the caller.
type Notifier interface {
	Notify(ctx context.Context, uid uint32, username, title, message string, timeout time.Duration) error
}

// New returns the notifier for the current platform. On non-Linux platforms it
// is a no-op.
func New() Notifier { return newPlatformNotifier() }

type noop struct{}

func (noop) Notify(context.Context, uint32, string, string, string, time.Duration) error {
	return nil
}
