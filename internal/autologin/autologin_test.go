package autologin

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDetectGDM(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "custom.conf", `
[daemon]
# AutomaticLoginEnable = true
AutomaticLoginEnable = true
AutomaticLogin = kid
`)
	cfg, ok := detect([]Source{{Path: path, Kind: "gdm"}})
	if !ok {
		t.Fatal("autologin not detected")
	}
	if cfg.User != "kid" || cfg.Kind != "gdm" || cfg.Source != path {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestDetectGDMDisabled(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "custom.conf", `
[daemon]
AutomaticLoginEnable = false
AutomaticLogin = kid
`)
	if _, ok := detect([]Source{{Path: path, Kind: "gdm"}}); ok {
		t.Fatal("disabled autologin must not be reported")
	}
}

func TestDetectGDMCommentIsIgnored(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "custom.conf", `
[daemon]
# AutomaticLoginEnable = true
# AutomaticLogin = kid
`)
	if _, ok := detect([]Source{{Path: path, Kind: "gdm"}}); ok {
		t.Fatal("commented-out autologin must not be reported")
	}
}

func TestDetectLightDMSeatSection(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "lightdm.conf", `
[Seat:*]
autologin-user=kid
autologin-user-timeout=0
`)
	cfg, ok := detect([]Source{{Path: path, Kind: "lightdm"}})
	if !ok || cfg.User != "kid" {
		t.Fatalf("cfg = %+v, ok = %v", cfg, ok)
	}
}

func TestDetectLightDMEmptyUser(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "lightdm.conf", "[Seat:*]\nautologin-user=\n")
	if _, ok := detect([]Source{{Path: path, Kind: "lightdm"}}); ok {
		t.Fatal("empty autologin-user must not be reported")
	}
}

func TestDetectSDDMDropInOverrides(t *testing.T) {
	dir := t.TempDir()
	main := write(t, dir, "sddm.conf", "[Autologin]\nUser=old\n")
	dropin := write(t, dir, "sddm.conf.d/10-autologin.conf", "[Autologin]\nUser=kid\n")
	cfg, ok := detect([]Source{
		{Path: main, Kind: "sddm"},
		{Path: filepath.Join(dir, "sddm.conf.d"), Kind: "sddm"},
	})
	if !ok {
		t.Fatal("autologin not detected")
	}
	if cfg.User != "kid" || cfg.Source != dropin {
		t.Fatalf("cfg = %+v, want kid from %s", cfg, dropin)
	}
}

func TestDetectNothing(t *testing.T) {
	if _, ok := detect([]Source{{Path: filepath.Join(t.TempDir(), "missing.conf"), Kind: "gdm"}}); ok {
		t.Fatal("missing file must not report autologin")
	}
}

func TestEnabledDefaultsToTrueWhenKeyMissing(t *testing.T) {
	// Some tools write AutomaticLogin without the Enable key.
	values := map[string]string{"daemon/automaticlogin": "kid"}
	origin := map[string]string{"daemon/automaticlogin": "/x"}
	user, _, ok := extract("gdm", values, origin)
	if !ok || user != "kid" {
		t.Fatalf("user = %q, ok = %v", user, ok)
	}
}
