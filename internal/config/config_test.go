package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadWebOverridesDefaults(t *testing.T) {
	path := write(t, "web.toml", `
[web]
listen = "127.0.0.1:18090"
admin_socket = "/tmp/test-admin.sock"
`)
	w, err := LoadWeb(path)
	if err != nil {
		t.Fatal(err)
	}
	if w.Listen != "127.0.0.1:18090" {
		t.Fatalf("listen = %q, want explicit value", w.Listen)
	}
	if w.AdminSocket != "/tmp/test-admin.sock" {
		t.Fatalf("admin_socket = %q", w.AdminSocket)
	}
}

func TestLoadWebDefaults(t *testing.T) {
	path := write(t, "web.toml", "[web]\n")
	w, err := LoadWeb(path)
	if err != nil {
		t.Fatal(err)
	}
	if w.Listen != "127.0.0.1:8090" {
		t.Fatalf("listen = %q", w.Listen)
	}
}

func TestLoadRejectsPlaceholderPassword(t *testing.T) {
	path := write(t, "config.toml", `
[admin]
username = "admin"
password_hash = "$2a$12$REPLACE_WITH_A_REAL_BCRYPT_HASH"

[daemon]
pam_socket = "/tmp/pam.sock"
admin_socket = "/tmp/admin.sock"
database = "/tmp/state.db"
web_user = "parental-control-web"
`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("expected placeholder rejection, got %v", err)
	}
}
