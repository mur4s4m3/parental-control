//go:build linux

package logind

import (
	"context"
	"fmt"

	"github.com/godbus/dbus/v5"
)

const (
	dest      = "org.freedesktop.login1"
	manager   = "/org/freedesktop/login1"
	ifaceName = "org.freedesktop.login1.Manager"
)

type dbusManager struct {
	conn *dbus.Conn
	obj  dbus.BusObject
}

type sessionInfo struct {
	ID   string
	UID  uint32
	User string
	Seat string
	Path dbus.ObjectPath
}

func newPlatformManager() (Manager, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, fmt.Errorf("logind: connect to system bus: %w", err)
	}
	return &dbusManager{conn: conn, obj: conn.Object(dest, manager)}, nil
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
		})
	}
	return out, nil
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
	// godbus has no context-aware Call on all versions; D-Bus calls against the
	// local system bus are short. Check ctx first so shutdown is not delayed.
	if ctx.Err() != nil {
		return &dbus.Call{Err: ctx.Err()}
	}
	return m.obj.Call(method, 0, args...)
}
