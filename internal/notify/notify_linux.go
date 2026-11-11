//go:build linux

package notify

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
)

// desktopNotifier shows a zenity dialog when the user has a graphical session
// and falls back to a desktop notification otherwise.
type desktopNotifier struct{}

func newPlatformNotifier() Notifier { return desktopNotifier{} }

// notifyTimeout caps how long a notification stays on screen.
const notifyTimeout = 60 * time.Second

func (desktopNotifier) Notify(ctx context.Context, uid uint32, username, title, message string, timeout time.Duration) error {
	// Never message root through a user session; root is not managed anyway.
	if uid == 0 || timeout <= 0 {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	env := desktopEnv(uid)
	if env != nil {
		if err := runZenity(ctx, uid, env, title, message, timeout); err == nil {
			return nil
		}
	}

	notifyFor := timeout
	if notifyFor > notifyTimeout {
		notifyFor = notifyTimeout
	}
	if err := notifyDBus(uid, title, message, notifyFor); err != nil {
		if env == nil {
			return fmt.Errorf("no desktop session for %s and no notification bus: %w", username, err)
		}
		return fmt.Errorf("zenity and desktop notification failed: %w", err)
	}
	return nil
}

// runZenity starts a modal warning that closes itself when the timeout
// elapses. The process runs as the session user so it can reach the user's
// Wayland or X11 display.
func runZenity(ctx context.Context, uid uint32, env []string, title, message string, timeout time.Duration) error {
	path, err := exec.LookPath("zenity")
	if err != nil {
		return err
	}
	seconds := int(timeout / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	cmd := exec.CommandContext(ctx, path,
		"--warning",
		"--no-markup",
		"--title", title,
		"--text", message,
		"--timeout", strconv.Itoa(seconds),
		"--width", "460",
	)
	cmd.Env = env
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	gid := gidFor(uid)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uid,
			Gid:    gid,
			Groups: []uint32{gid},
		},
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	// Give zenity a moment to fail on a broken display so the caller can fall
	// back to a notification. A dialog that is still running is a success.
	select {
	case err := <-waited:
		return err
	case <-time.After(500 * time.Millisecond):
		return nil
	}
}

func notifyDBus(uid uint32, title, message string, timeout time.Duration) error {
	conn, err := dbus.Connect(fmt.Sprintf("unix:path=/run/user/%d/bus", uid))
	if err != nil {
		return fmt.Errorf("connect user bus: %w", err)
	}
	defer conn.Close()

	obj := conn.Object("org.freedesktop.Notifications", dbus.ObjectPath("/org/freedesktop/Notifications"))
	hints := map[string]dbus.Variant{
		"urgency": dbus.MakeVariant(byte(2)), // critical
	}
	call := obj.Call("org.freedesktop.Notifications.Notify", 0,
		"parental-control", // app_name
		uint32(0),          // replaces_id
		"",                 // app_icon
		title,
		message,
		[]string{}, // actions
		hints,
		int32(timeout/time.Millisecond),
	)
	if call.Err != nil {
		return fmt.Errorf("org.freedesktop.Notifications.Notify: %w", call.Err)
	}
	return nil
}

// desktopEnv finds a process of uid with a graphical session and returns the
// environment a GUI program needs. It returns nil when no such process exists.
func desktopEnv(uid uint32) []string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var withoutBus []string
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		dir := "/proc/" + entry.Name()
		info, err := os.Stat(dir)
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != uid {
			continue
		}
		raw, err := os.ReadFile(dir + "/environ")
		if err != nil {
			continue
		}
		source := parseEnviron(string(raw))
		if source["DISPLAY"] == "" && source["WAYLAND_DISPLAY"] == "" {
			continue
		}
		env := envFor(uid, source)
		if source["DBUS_SESSION_BUS_ADDRESS"] != "" {
			return env
		}
		if withoutBus == nil {
			withoutBus = env
		}
	}
	return withoutBus
}

func envFor(uid uint32, source map[string]string) []string {
	keys := []string{
		"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
		"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
		"HOME", "USER", "LOGNAME",
		"LANG", "LC_ALL", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP",
	}
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	for _, key := range keys {
		if value := source[key]; value != "" {
			env = append(env, key+"="+value)
		}
	}
	if source["XDG_RUNTIME_DIR"] == "" {
		env = append(env, fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid))
	}
	if source["DBUS_SESSION_BUS_ADDRESS"] == "" {
		env = append(env, fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", uid))
	}
	return env
}

func parseEnviron(raw string) map[string]string {
	env := make(map[string]string)
	for _, item := range strings.Split(raw, "\x00") {
		key, value, ok := strings.Cut(item, "=")
		if ok && key != "" {
			env[key] = value
		}
	}
	return env
}

func gidFor(uid uint32) uint32 {
	// /run/user/<uid> is created by pam_systemd with the user's primary group;
	// this avoids an NSS lookup in a CGO-free binary.
	if info, err := os.Stat(fmt.Sprintf("/run/user/%d", uid)); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			return stat.Gid
		}
	}
	return uid
}
