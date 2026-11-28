//go:build linux

package logind

import (
	"context"
	"fmt"

	"github.com/godbus/dbus/v5"
)

const (
	dest         = "org.freedesktop.login1"
	manager      = "/org/freedesktop/login1"
	ifaceName    = "org.freedesktop.login1.Manager"
	ifaceSession = "org.freedesktop.login1.Session"
)

type dbusManager struct {
	conn *dbus.Conn
}

type sessionInfo struct {
	ID   string
	UID  uint32
	User string
	Seat string
	Path dbus.ObjectPath
}

// newPlatformManager never fails. The system bus is dialled on the first sweep,
// not at startup, so a daemon started before dbus/logind still brings up the
// PAM socket (which must exist before any login is attempted).
func newPlatformManager() (Manager, error) {
	return newLazy(connectSystemBus), nil
}

func connectSystemBus() (Manager, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, fmt.Errorf("logind: connect to system bus: %w", err)
	}
	return &dbusManager{conn: conn}, nil
}

func (m *dbusManager) ListSessions(ctx context.Context) ([]Session, error) {
	var infos []sessionInfo
	if err := m.call(ctx, ifaceName+".ListSessions").Store(&infos); err != nil {
		return nil, fmt.Errorf("logind: ListSessions: %w", err)
	}
	out := make([]Session, 0, len(infos))
	for _, info := range infos {
		out = append(out, Session{
			ID:       info.ID,
			Username: info.User,
			UID:      info.UID,
			Seat:     info.Seat,
			Service:  m.sessionService(ctx, info.Path),
		})
	}
	return out, nil
}

// sessionService reads the PAM service that created the session (for example
// "gdm-password" or "gdm-autologin"). It is diagnostic only: a failure leaves
// the field empty and never breaks the sweep.
//
// D-Bus properties are read through org.freedesktop.DBus.Properties.Get; the
// session interface itself has no Get method.
func (m *dbusManager) sessionService(ctx context.Context, path dbus.ObjectPath) string {
	if path == "" {
		return ""
	}
	var value dbus.Variant
	if err := m.callOn(ctx, path, "org.freedesktop.DBus.Properties.Get", ifaceSession, "Service").Store(&value); err != nil {
		return ""
	}
	service, _ := value.Value().(string)
	return service
}

func (m *dbusManager) TerminateSession(ctx context.Context, id string) error {
	if err := m.call(ctx, ifaceName+".TerminateSession", id).Err; err != nil {
		return fmt.Errorf("logind: TerminateSession(%s): %w", id, err)
	}
	return nil
}

func (m *dbusManager) LockSession(ctx context.Context, id string) error {
	if err := m.call(ctx, ifaceName+".LockSession", id).Err; err != nil {
		return fmt.Errorf("logind: LockSession(%s): %w", id, err)
	}
	return nil
}

func (m *dbusManager) call(ctx context.Context, method string, args ...any) *dbus.Call {
	return m.callOn(ctx, manager, method, args...)
}

func (m *dbusManager) callOn(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	// godbus has no context-aware Call on all versions; D-Bus calls against the
	// local system bus are short. Check ctx first so shutdown is not delayed.
	if ctx.Err() != nil {
		return &dbus.Call{Err: ctx.Err()}
	}
	return m.conn.Object(dest, path).Call(method, 0, args...)
}
