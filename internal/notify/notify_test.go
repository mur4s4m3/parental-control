//go:build linux

package notify

import (
	"strings"
	"testing"
)

func TestParseEnviron(t *testing.T) {
	env := parseEnviron("DISPLAY=:0\x00WAYLAND_DISPLAY=wayland-0\x00EMPTY=\x00no-equals\x00")
	if env["DISPLAY"] != ":0" {
		t.Fatalf("DISPLAY = %q", env["DISPLAY"])
	}
	if env["WAYLAND_DISPLAY"] != "wayland-0" {
		t.Fatalf("WAYLAND_DISPLAY = %q", env["WAYLAND_DISPLAY"])
	}
	if _, ok := env["no-equals"]; ok {
		t.Fatal("entry without '=' must be ignored")
	}
}

func TestEnvForFiltersAndFillsDefaults(t *testing.T) {
	source := map[string]string{
		"DISPLAY":      ":1",
		"XAUTHORITY":   "/run/user/1000/gdm/Xauthority",
		"HOME":         "/home/kid",
		"SECRET_TOKEN": "must-not-leak",
	}
	env := envFor(1000, source)
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"DISPLAY=:1",
		"XAUTHORITY=/run/user/1000/gdm/Xauthority",
		"HOME=/home/kid",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("env missing %q: %v", want, env)
		}
	}
	if strings.Contains(joined, "SECRET_TOKEN") {
		t.Fatalf("env leaked an unexpected variable: %v", env)
	}
}

func TestEnvForKeepsSessionBus(t *testing.T) {
	env := envFor(1000, map[string]string{
		"WAYLAND_DISPLAY":          "wayland-0",
		"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
		"XDG_RUNTIME_DIR":          "/run/user/1000",
		"HOME":                     "/home/kid",
	})
	joined := strings.Join(env, "\n")
	if strings.Count(joined, "DBUS_SESSION_BUS_ADDRESS=") != 1 {
		t.Fatalf("session bus duplicated: %v", env)
	}
	if !strings.Contains(joined, "WAYLAND_DISPLAY=wayland-0") {
		t.Fatalf("WAYLAND_DISPLAY missing: %v", env)
	}
}
