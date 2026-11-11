package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestCheckAccountCommandReportsUnmanagedAccount(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	configText := fmt.Sprintf(`[daemon]
pam_socket = %q
admin_socket = %q
database = %q
web_user = "parental-control-web"

[admin]
username = "admin"
password_hash = %q
`, filepath.Join(dir, "pam.sock"), filepath.Join(dir, "admin.sock"),
		filepath.Join(dir, "state.db"), "$2a$10$abcdefghijklmnopqrstuv")

	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := checkAccountCommand(configPath, "kid", &out); err != nil {
		t.Fatalf("checkAccountCommand: %v", err)
	}
	text := out.String()
	for _, want := range []string{"PAM wiring:", "account:       kid", "managed:       NO"} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %q:\n%s", want, text)
		}
	}
}

func TestHashPasswordCommandPipe(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := hashPasswordCommand(strings.NewReader("correct horse\n"), &out, &errOut); err != nil {
		t.Fatalf("hashPasswordCommand: %v", err)
	}
	hash := strings.TrimSpace(out.String())
	if !strings.HasPrefix(hash, "$2") {
		t.Fatalf("output is not a bcrypt hash: %q", hash)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("correct horse")); err != nil {
		t.Fatalf("hash does not match password: %v", err)
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", errOut.String())
	}
}

func TestHashFromReaderTrimsLineEndings(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{"lf", "secret\n", "secret"},
		{"crlf", "secret\r\n", "secret"},
		{"no newline", "secret", "secret"},
		{"inner and outer spaces", "  secret  \n", "  secret  "},
		{"colon and unicode", "pässwörd: 42\n", "pässwörd: 42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := hashFromReader(strings.NewReader(tc.input), &out); err != nil {
				t.Fatalf("hashFromReader: %v", err)
			}
			hash := strings.TrimSpace(out.String())
			if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(tc.want)); err != nil {
				t.Fatalf("hash does not match %q: %v", tc.want, err)
			}
		})
	}
}

func TestHashFromReaderErrors(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{"empty", "", "empty password"},
		{"newline only", "\r\n", "empty password"},
		{"too long", strings.Repeat("a", 73) + "\n", "at most 72"},
		{"oversized input", strings.Repeat("a", 4096), "too long"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := hashFromReader(strings.NewReader(tc.input), &out)
			if err == nil {
				t.Fatalf("expected an error, got hash %q", out.String())
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}
